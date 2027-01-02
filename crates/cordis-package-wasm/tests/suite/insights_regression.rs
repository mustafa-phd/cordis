use crate::common::{PluginSpec, compile_bytes, compile_plugin, default_loader, mount_compiled, permissive_loader};
use cordis_core::{Context, Inject};
use cordis_package_wasm::{CompileOptions, ComponentOptions, WasmEvent, WasmEventEnvelope, WasmPluginConfig, WasmPluginManifest, WasmResourceLimits, WasmWasiPolicy, WasmWasiPreopenDir, Wire};
use std::sync::Arc;

#[cfg(unix)]
#[tokio::test]
async fn wasi_preopened_dir_rejects_symlink_host_path() {
  struct TempDirGuard(std::path::PathBuf);
  impl Drop for TempDirGuard {
    fn drop(&mut self) {
      let _ = std::fs::remove_dir_all(&self.0);
    }
  }
  let root = TempDirGuard(std::env::temp_dir().join(format!("cordis-preopen-symlink-{}", std::process::id())));
  let _ = std::fs::remove_dir_all(&root.0);
  let real_dir = root.0.join("real");
  let link_dir = root.0.join("link");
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

#[cfg(feature = "bridge-timer")]
#[test]
fn timer_map_timer_kind_covers_custom_and_wire_roundtrip() {
  use cordis_package_wasm::bridges::timer::map_timer_kind;
  use cordis_package_wasm::wire::services::timer::WireTimerKind;
  use cordis_package_wasm::{decode_postcard, encode_postcard};
  use cordis_timer::TimerKind;

  assert_eq!(map_timer_kind(TimerKind::After), WireTimerKind::After);
  assert_eq!(map_timer_kind(TimerKind::At), WireTimerKind::After);
  assert_eq!(map_timer_kind(TimerKind::Every), WireTimerKind::Every);
  assert_eq!(map_timer_kind(TimerKind::FixedDelay), WireTimerKind::Every);
  assert_eq!(map_timer_kind(TimerKind::Cron), WireTimerKind::Cron);

  let encoded = encode_postcard(&WireTimerKind::Custom).unwrap();
  assert_eq!(encoded, vec![3]);
  let decoded: WireTimerKind = decode_postcard(&encoded).unwrap();
  assert_eq!(decoded, WireTimerKind::Custom);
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

#[test]
fn config_schema_eq_and_http_headers_set_inline_miss() {
  use cordis_package_wasm::wire::config::{ConfigFieldSchema, ConfigFieldType, ConfigSchema, WireConfigValue};
  use cordis_package_wasm::wire::services::http::HttpHeaders;

  fn assert_eq_trait<T: Eq>() {}
  assert_eq_trait::<ConfigFieldSchema<WireConfigValue>>();
  assert_eq_trait::<ConfigSchema<WireConfigValue>>();

  let field = ConfigFieldSchema { field_type: ConfigFieldType::Int, required: true, default: Some(WireConfigValue::Int(5000)), secret: false };
  let schema_a = ConfigSchema { fields: std::collections::BTreeMap::from([("timeout_ms".into(), field.clone())]), strict: true };
  let schema_b = ConfigSchema { fields: std::collections::BTreeMap::from([("timeout_ms".into(), field)]), strict: true };
  assert_eq!(schema_a, schema_b);

  // HttpHeaders::set inline-miss delegates to append, spills cleanly, and updates in place.
  let mut headers = HttpHeaders::new();
  for i in 0..12 {
    headers.set(format!("X-Key-{i}"), format!("v{i}"));
  }
  assert_eq!(headers.len(), 12);
  assert_eq!(headers.get("x-key-0"), Some("v0"));
  assert_eq!(headers.get("x-key-11"), Some("v11"));
  headers.set("x-key-0", "updated-0");
  headers.set("X-KEY-11", "updated-11");
  assert_eq!(headers.len(), 12);
  assert_eq!(headers.get("X-Key-0"), Some("updated-0"));
  assert_eq!(headers.get("x-key-11"), Some("updated-11"));
}

#[cfg(feature = "wasi-http")]
#[tokio::test]
async fn wasi_http_fields_from_list_and_mutable_immutable_precedence() {
  use crate::common::{self, mount_loaded, wasi_get_request};
  // Tests fields.from-list case-folding & error variants, mutable in-place set/append,
  // and immutable incoming-request headers returning Immutable (tag 2) ahead of InvalidSyntax/Forbidden.
  let types_decl = common::WASI_HTTP_TYPES_IMPORT_DECL.replace("wasi:http/types@0.2.0", "wasi:http/types@0.2.6").replace(
    r#"(export "[constructor]fields" (func (result (own $fields))))"#,
    r#"(export "[constructor]fields" (func (result (own $fields))))
        (export "[static]fields.from-list" (func (param "entries" (list (tuple string (list u8)))) (result (result (own $fields) (error $he)))))
        (export "[method]fields.get" (func (param "self" (borrow $fields)) (param "name" string) (result (list (list u8)))))
        (export "[method]fields.set" (func (param "self" (borrow $fields)) (param "name" string) (param "value" (list (list u8))) (result (result (error $he)))))
        (export "[method]fields.delete" (func (param "self" (borrow $fields)) (param "name" string) (result (result (error $he)))))"#,
  );
  let wat = format!(
    r#"(component
      {types_decl}
      {mem}
      (alias export $http-types "fields" (type $fields))
      (alias export $http-types "incoming-request" (type $inc-req))
      (alias export $http-types "response-outparam" (type $resp-out))
      (core func $c-from-list (canon lower (func $http-types "[static]fields.from-list") (memory $memory)))
      (core func $c-get (canon lower (func $http-types "[method]fields.get") (memory $memory) (realloc $realloc)))
      (core func $c-set (canon lower (func $http-types "[method]fields.set") (memory $memory)))
      (core func $c-append (canon lower (func $http-types "[method]fields.append") (memory $memory)))
      (core func $c-delete (canon lower (func $http-types "[method]fields.delete") (memory $memory)))
      (core func $c-req-hdrs (canon lower (func $http-types "[method]incoming-request.headers")))
      (core func $c-resp-new (canon lower (func $http-types "[constructor]outgoing-response")))
      (core func $c-out-set (canon lower (func $http-types "[static]response-outparam.set") (memory $memory)))
      (core func $c-fdrop (canon resource.drop $fields))
      (core module $impl
        (import "env" "memory" (memory 2))
        (import "env" "from-list" (func $from-list (param i32 i32 i32)))
        (import "env" "get" (func $get (param i32 i32 i32 i32)))
        (import "env" "set" (func $set (param i32 i32 i32 i32 i32 i32)))
        (import "env" "append" (func $append (param i32 i32 i32 i32 i32 i32)))
        (import "env" "delete" (func $delete (param i32 i32 i32 i32)))
        (import "env" "req-hdrs" (func $req-hdrs (param i32) (result i32)))
        (import "env" "resp-new" (func $resp-new (param i32) (result i32)))
        (import "env" "out-set" (func $out-set (param i32 i32 i32 i32 i64 i32 i32 i32 i32)))
        (import "env" "fdrop" (func $fdrop (param i32)))
        (func (export "handle") (param $req i32) (param $out i32)
          (local $f i32) (local $imm i32) (local $resp i32)
          ;; 1. from-list with [("X-Dup", "a"), ("x-dup", "b")] -> Ok($f)
          (i32.store (i32.const 4096) (i32.const 1024)) (i32.store (i32.const 4100) (i32.const 5))
          (i32.store (i32.const 4104) (i32.const 1040)) (i32.store (i32.const 4108) (i32.const 1))
          (i32.store (i32.const 4112) (i32.const 1032)) (i32.store (i32.const 4116) (i32.const 5))
          (i32.store (i32.const 4120) (i32.const 1044)) (i32.store (i32.const 4124) (i32.const 1))
          (call $from-list (i32.const 4096) (i32.const 2) (i32.const 512))
          (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable)))
          (local.set $f (i32.load (i32.const 516)))

          ;; Verify get("x-dup") returns 2 values.
          (call $get (local.get $f) (i32.const 1032) (i32.const 5) (i32.const 512))
          (if (i32.ne (i32.load (i32.const 516)) (i32.const 2)) (then (unreachable)))

          ;; append("X-Dup", "c") -> 3 values, then set("x-dup", ["z"]) -> 1 value in place.
          (call $append (local.get $f) (i32.const 1024) (i32.const 5) (i32.const 1048) (i32.const 1) (i32.const 512))
          (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable)))
          (call $get (local.get $f) (i32.const 1032) (i32.const 5) (i32.const 512))
          (if (i32.ne (i32.load (i32.const 516)) (i32.const 3)) (then (unreachable)))

          (i32.store (i32.const 4200) (i32.const 1052)) (i32.store (i32.const 4204) (i32.const 1))
          (call $set (local.get $f) (i32.const 1032) (i32.const 5) (i32.const 4200) (i32.const 1) (i32.const 512))
          (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable)))
          (call $get (local.get $f) (i32.const 1032) (i32.const 5) (i32.const 512))
          (if (i32.ne (i32.load (i32.const 516)) (i32.const 1)) (then (unreachable)))

          ;; 2. from-list with forbidden "host" -> Err(Forbidden = 1)
          (i32.store (i32.const 4300) (i32.const 1056)) (i32.store (i32.const 4304) (i32.const 4))
          (i32.store (i32.const 4308) (i32.const 1040)) (i32.store (i32.const 4312) (i32.const 1))
          (call $from-list (i32.const 4300) (i32.const 1) (i32.const 512))
          (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 1)) (then (unreachable)))
          (if (i32.ne (i32.load8_u (i32.const 516)) (i32.const 1)) (then (unreachable)))

          ;; 3. from-list with invalid syntax "bad name" -> Err(InvalidSyntax = 0)
          (i32.store (i32.const 4300) (i32.const 1064)) (i32.store (i32.const 4304) (i32.const 8))
          (call $from-list (i32.const 4300) (i32.const 1) (i32.const 512))
          (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 1)) (then (unreachable)))
          (if (i32.ne (i32.load8_u (i32.const 516)) (i32.const 0)) (then (unreachable)))

          ;; 4. Immutable incoming request headers: Immutable (2) takes precedence over InvalidSyntax and Forbidden.
          (local.set $imm (call $req-hdrs (local.get $req)))
          (call $append (local.get $imm) (i32.const 1064) (i32.const 8) (i32.const 1040) (i32.const 1) (i32.const 512))
          (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 1)) (then (unreachable)))
          (if (i32.ne (i32.load8_u (i32.const 513)) (i32.const 2)) (then (unreachable)))

          (call $set (local.get $imm) (i32.const 1056) (i32.const 4) (i32.const 4200) (i32.const 1) (i32.const 512))
          (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 1)) (then (unreachable)))
          (if (i32.ne (i32.load8_u (i32.const 513)) (i32.const 2)) (then (unreachable)))

          (call $delete (local.get $imm) (i32.const 1064) (i32.const 8) (i32.const 512))
          (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 1)) (then (unreachable)))
          (if (i32.ne (i32.load8_u (i32.const 513)) (i32.const 2)) (then (unreachable)))

          (call $fdrop (local.get $imm))
          (local.set $resp (call $resp-new (local.get $f)))
          (call $out-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
        )
      )
      (core instance $impl_inst (instantiate $impl (with "env" (instance
        (export "memory" (memory $memory))
        (export "from-list" (func $c-from-list))
        (export "get" (func $c-get))
        (export "set" (func $c-set))
        (export "append" (func $c-append))
        (export "delete" (func $c-delete))
        (export "req-hdrs" (func $c-req-hdrs))
        (export "resp-new" (func $c-resp-new))
        (export "out-set" (func $c-out-set))
        (export "fdrop" (func $c-fdrop))
      ))))
      (func $lifted-handle (param "request" (own $inc-req)) (param "response-out" (own $resp-out)) (canon lift (core func $impl_inst "handle")))
      (instance $ih (export "incoming-request" (type $inc-req)) (export "response-outparam" (type $resp-out)) (export "handle" (func $lifted-handle)))
      (export "wasi:http/incoming-handler@0.2.6" (instance $ih))
    )"#,
    mem = common::mem_mod_wat(
      2,
      8192,
      r#"(data (i32.const 1024) "X-Dup") (data (i32.const 1032) "x-dup") (data (i32.const 1040) "a") (data (i32.const 1044) "b") (data (i32.const 1048) "c") (data (i32.const 1052) "z") (data (i32.const 1056) "host") (data (i32.const 1064) "bad name")"#,
    ),
  );
  let ctx = Context::new();
  let loader = permissive_loader(WasmResourceLimits::default());
  let (fiber, handle) = mount_loaded(&ctx, &loader, "fields-precedence-inplace", wat::parse_str(&wat).unwrap()).await.unwrap();
  let resp = handle.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.unwrap();
  assert_eq!(resp.status, 200);
  assert_eq!(resp.headers, vec![("x-dup".to_owned(), b"z".to_vec())]);
  fiber.dispose().await.unwrap();
}

#[cfg(feature = "wasi-cloud")]
#[tokio::test]
async fn wasi_kv_swap_early_error_cleans_up_cas_resource_without_leak() {
  use crate::common::{self, mount_loaded};
  use cordis_package_wasm::KvStore;
  for ver in ["0.2.0-draft", "0.2.0-draft2"] {
    let wat = format!(
      r#"(component
        (import "wasi:keyvalue/store@{ver}" (instance $kv-store
          (type $err (variant (case "no-such-store") (case "access-denied") (case "other" string)))
          (export "error" (type $e (eq $err)))
          (export "bucket" (type $bucket (sub resource)))
          (export "open" (func (param "identifier" string) (result (result (own $bucket) (error $e)))))
          (export "[method]bucket.set" (func (param "self" (borrow $bucket)) (param "key" string) (param "value" (list u8)) (result (result (error $e)))))
        ))
        (alias export $kv-store "error" (type $e))
        (alias export $kv-store "bucket" (type $bucket))
        (import "wasi:keyvalue/atomics@{ver}" (instance $kv-atomics
          (export "error" (type $ae (eq $e)))
          (export "bucket" (type $ab (eq $bucket)))
          (export "cas" (type $cas (sub resource)))
          (type $cas-err (variant (case "store-error" $ae) (case "cas-failed" (own $cas))))
          (export "cas-error" (type $ce (eq $cas-err)))
          (export "[static]cas.new" (func (param "bucket" (borrow $ab)) (param "key" string) (result (result (own $cas) (error $ae)))))
          (export "swap" (func (param "cas" (own $cas)) (param "value" (list u8)) (result (result (error $ce)))))
        ))
        (alias export $kv-atomics "cas" (type $cas))
        {mem}
        (core func $c-open (canon lower (func $kv-store "open") (memory $memory) (realloc $realloc)))
        (core func $c-set (canon lower (func $kv-store "[method]bucket.set") (memory $memory) (realloc $realloc)))
        (core func $c-cas-new (canon lower (func $kv-atomics "[static]cas.new") (memory $memory) (realloc $realloc)))
        (core func $c-swap (canon lower (func $kv-atomics "swap") (memory $memory) (realloc $realloc)))
        (core func $c-bdrop (canon resource.drop $bucket))
        (core module $impl
          (import "env" "memory" (memory 2))
          (import "env" "open" (func $open (param i32 i32 i32)))
          (import "env" "set" (func $set (param i32 i32 i32 i32 i32 i32)))
          (import "env" "cas-new" (func $cas-new (param i32 i32 i32 i32)))
          (import "env" "swap" (func $swap (param i32 i32 i32 i32)))
          (import "env" "bdrop" (func $bdrop (param i32)))
          (func $ret (param $p i32) (param $l i32) (result i32)
            (i32.store (i32.const 256) (i32.const 0))
            (i32.store (i32.const 260) (local.get $p))
            (i32.store (i32.const 264) (local.get $l))
            (i32.const 256)
          )
          (func (export "apply") (param i32 i32) (result i32) {ok_unit})
          (func (export "on-event") (param i32 i32 i32 i32) (result i32) {ok_unit})
          (func (export "dispose"))
          (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
            (local $b i32) (local $c i32) (local $i i32)
            (call $open (i32.const 1024) (i32.const 3) (i32.const 512))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable)))
            (local.set $b (i32.load (i32.const 516)))
            (call $set (local.get $b) (i32.const 1032) (i32.const 1) (i32.const 1040) (i32.const 2) (i32.const 512))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable)))
            ;; Loop 70 times (exceeding the 64-handle cloud resource cap):
            ;; Oversized 8-byte swap value fails early; CAS must be deleted & counter decremented each time.
            (loop $lp
              (call $cas-new (local.get $b) (i32.const 1032) (i32.const 1) (i32.const 512))
              (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable)))
              (local.set $c (i32.load (i32.const 516)))
              (call $swap (local.get $c) (i32.const 1048) (i32.const 8) (i32.const 512))
              ;; Result::Err (1), CasError::StoreError (0)
              (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 1)) (then (unreachable)))
              (if (i32.ne (i32.load8_u (i32.const 516)) (i32.const 0)) (then (unreachable)))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br_if $lp (i32.lt_u (local.get $i) (i32.const 70)))
            )
            ;; Final valid 2-byte swap must succeed.
            (call $cas-new (local.get $b) (i32.const 1032) (i32.const 1) (i32.const 512))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable)))
            (local.set $c (i32.load (i32.const 516)))
            (call $swap (local.get $c) (i32.const 1060) (i32.const 2) (i32.const 512))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable)))
            (call $bdrop (local.get $b))
            (i32.store8 (i32.const 2048) (i32.const 42))
            (call $ret (i32.const 2048) (i32.const 1))
          )
        )
        (core instance $impl_inst (instantiate $impl (with "env" (instance
          (export "memory" (memory $memory))
          (export "open" (func $c-open))
          (export "set" (func $c-set))
          (export "cas-new" (func $c-cas-new))
          (export "swap" (func $c-swap))
          (export "bdrop" (func $c-bdrop))
        ))))
        {lifts}
      )"#,
      mem = common::mem_mod_wat(2, 4096, r#"(data (i32.const 1024) "app") (data (i32.const 1032) "k") (data (i32.const 1040) "v1") (data (i32.const 1048) "12345678") (data (i32.const 1060) "v2")"#),
      ok_unit = common::OK_UNIT_WAT,
      lifts = common::GUEST_LIFTS_AND_EXPORT_WAT,
    );
    let ctx = Context::new();
    let kv = KvStore::new();
    let limits = WasmResourceLimits { max_payload_bytes: 4, ..WasmResourceLimits::default() };
    let loader = permissive_loader(limits).with_kv_store(kv.clone()).with_allowed_kv_stores(["app"]);
    let (fiber, handle) = mount_loaded(&ctx, &loader, &format!("kv-swap-cleanup-{ver}"), wat::parse_str(&wat).unwrap()).await.unwrap();
    let out = handle.call_service("kv", "swap_cleanup", Vec::new()).await.unwrap();
    assert_eq!(out, vec![42], "swap early error cleanup failed for {ver}");
    assert_eq!(kv.get("app", "k").as_deref(), Some(b"v2".as_slice()));
    fiber.dispose().await.unwrap();
  }
}

#[cfg(feature = "wasi-cloud")]
#[tokio::test]
async fn wasi_otel_attr_json_escapes_surrogates_and_oversize_edges() {
  use crate::common;
  use cordis_package_wasm::{WasmPluginObserver, WasmSpanRecord};
  use std::sync::Mutex;
  let oversize_valid = format!("\"{}\"", "abcdefghijklMNOPQRSTUVWXYZ".repeat(4));
  let oversize_invalid = format!("\"ab\"cd{}\"", "x".repeat(80));
  let attrs_data = [("esc", "\"a\\n\\\"b\""), ("surr", "\"\\uD83D\\uDE00\""), ("bad", "\"\\x\""), ("plain", "raw_val"), ("big_ok", oversize_valid.as_str()), ("big_bad", oversize_invalid.as_str())];
  // Lay out strings starting at offset 2048 and build key-value descriptor array at offset 4096.
  let mut data_segs = String::from(r#"(data (i32.const 1024) "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") (data (i32.const 1064) "1111111111111111") (data (i32.const 1088) "edge-span")"#);
  let mut stores = String::new();
  let mut off = 2048usize;
  for (idx, (k, v)) in attrs_data.iter().enumerate() {
    let k_off = off;
    let k_hex: String = k.as_bytes().iter().map(|b| format!("\\{b:02x}")).collect();
    data_segs.push_str(&format!(r#" (data (i32.const {k_off}) "{k_hex}")"#));
    off += k.len() + 1;
    let v_off = off;
    let v_hex: String = v.as_bytes().iter().map(|b| format!("\\{b:02x}")).collect();
    data_segs.push_str(&format!(r#" (data (i32.const {v_off}) "{v_hex}")"#));
    off += v.len() + 1;
    let entry = 4096 + idx * 16;
    stores.push_str(&format!(
      "(i32.store (i32.const {entry}) (i32.const {k_off})) (i32.store (i32.const {}) (i32.const {})) (i32.store (i32.const {}) (i32.const {v_off})) (i32.store (i32.const {}) (i32.const {}))\n",
      entry + 4,
      k.len(),
      entry + 8,
      entry + 12,
      v.len()
    ));
  }
  let attr_count = attrs_data.len();
  let otel_tracing = crate::common_wat::wat_otel_tracing_import("$ot-trace", Some(("$dt", "$kv", "$scope")), false);
  let wat = format!(
    r#"(component
      (import "wasi:clocks/wall-clock@0.2.0" (instance $wc
        (type $dt-def (record (field "seconds" u64) (field "nanoseconds" u32)))
        (export "datetime" (type $dt (eq $dt-def)))
      ))
      (alias export $wc "datetime" (type $dt))
      (import "wasi:otel/types@0.2.0-rc.2" (instance $ot-types
        (type $kv-def (record (field "key" string) (field "value" string)))
        (export "key-value" (type $kv (eq $kv-def)))
        (type $scope-def (record (field "name" string) (field "version" (option string)) (field "schema-url" (option string)) (field "attributes" (list $kv))))
        (export "instrumentation-scope" (type $scope (eq $scope-def)))
      ))
      (alias export $ot-types "key-value" (type $kv))
      (alias export $ot-types "instrumentation-scope" (type $scope))
      {otel_tracing}
      {mem}
      (core func $c-on-end (canon lower (func $ot-trace "on-end") (memory $memory)))
      (core module $impl
        (import "env" "memory" (memory 2))
        (import "env" "on-end" (func $on-end (param i32)))
        (func (export "apply") (param i32 i32) (result i32) {ok_unit})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {ok_unit})
        (func (export "dispose"))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
          {stores}
          ;; span-data struct at 8192 (zero-initialized).
          (memory.fill (i32.const 8192) (i32.const 0) (i32.const 256))
          ;; name (offset 0)
          (i32.store (i32.const 8192) (i32.const 1088)) (i32.store (i32.const 8196) (i32.const 9))
          ;; span-context.trace-id (offset 8), span-id (offset 16)
          (i32.store (i32.const 8200) (i32.const 1024)) (i32.store (i32.const 8204) (i32.const 32))
          (i32.store (i32.const 8208) (i32.const 1064)) (i32.store (i32.const 8212) (i32.const 16))
          ;; attributes list (ptr at offset 80, len at offset 84)
          (i32.store (i32.const 8272) (i32.const 4096)) (i32.store (i32.const 8276) (i32.const {attr_count}))
          (call $on-end (i32.const 8192))
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (i32.const 0))
          (i32.store (i32.const 264) (i32.const 0))
          (i32.const 256)
        )
      )
      (core instance $impl_inst (instantiate $impl (with "env" (instance
        (export "memory" (memory $memory))
        (export "on-end" (func $c-on-end))
      ))))
      {lifts}
    )"#,
    mem = common::mem_mod_wat(2, 16384, &data_segs),
    ok_unit = common::OK_UNIT_WAT,
    lifts = common::GUEST_LIFTS_AND_EXPORT_WAT,
  );
  let ctx = Context::new();
  let spans: Arc<Mutex<Vec<WasmSpanRecord>>> = Arc::new(Mutex::new(Vec::new()));
  let s_cb = Arc::clone(&spans);
  let obs = WasmPluginObserver::new().with_on_span(move |s| s_cb.lock().unwrap().push(s.clone()));
  let loader = permissive_loader(WasmResourceLimits { max_span_string_bytes: 12, ..WasmResourceLimits::default() });
  let compiled = compile_bytes(&loader, "otel-json-edges", wat::parse_str(&wat).unwrap(), CompileOptions::default()).await.unwrap();
  let (fiber, handle, _) = mount_compiled(&ctx, &loader, compiled, Inject::default(), None, WasmPluginConfig::default(), Some(obs)).await;
  handle.call_service("otel", "edges", Vec::new()).await.unwrap();
  {
    let recorded = spans.lock().unwrap();
    let span = recorded.iter().find(|s| s.name == "edge-span").expect("recorded edge-span");
    assert_eq!(
      span.attributes,
      vec![
        ("esc".into(), "\"a\\n\\\"b\"".into()),
        ("surr".into(), "\"\\uD83D\\uDE0".into()),
        ("bad".into(), "\"\\x\"".into()),
        ("plain".into(), "raw_val".into()),
        ("big_ok".into(), "\"abcdefghijk".into()),
        ("big_bad".into(), "\"ab\"cdxxxxxx".into()),
      ]
    );
  }
  fiber.dispose().await.unwrap();
}

#[cfg(all(feature = "wasi-http", feature = "bridge-http"))]
#[tokio::test]
async fn outbound_http_respects_custom_max_redirects_above_20_and_exact_hop_cap() {
  use crate::common::{WasiHttpWatSpec, compile_wasi_http_component, mount_loaded, outbound_loader, rpc_call, wasi_get_request};
  use cordis_http::{Http, HttpConfig};
  use cordis_package_wasm::bridges::http_client_rpc_service_with_policy;
  use cordis_package_wasm::wire::services::http::{HttpRequest, HttpResponse};
  use cordis_package_wasm::{OutboundHostMatcher, WasmHttpPolicy, WasmRpcCallerContext};
  use std::collections::HashSet;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind redirect server");
  let addr = listener.local_addr().expect("local addr");
  let authority = format!("127.0.0.1:{}", addr.port());
  let server = tokio::spawn(async move {
    while let Ok((mut sock, _)) = listener.accept().await {
      tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let Ok(n) = sock.read(&mut buf).await else { return };
        if n == 0 {
          return;
        }
        let req_str = String::from_utf8_lossy(&buf[..n]);
        let path = req_str.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/");
        let reply = if path == "/forbidden" {
          "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/denied\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
        } else if let Some(rest) = path.strip_prefix("/hop/") {
          let mut parts = rest.split('/');
          let cur: usize = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
          let total: usize = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
          if cur < total {
            format!("HTTP/1.1 302 Found\r\nLocation: /hop/{}/{total}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", cur + 1)
          } else {
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone".to_owned()
          }
        } else {
          "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
        };
        let _ = sock.write_all(reply.as_bytes()).await;
      });
    }
  });

  let ctx = Context::new();
  let origin = format!("http://{authority}");
  let allowed = Arc::new(OutboundHostMatcher::compile([origin.as_str()]).expect("compile allowed"));
  let caller = WasmRpcCallerContext::for_plugin(42, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_context(ctx.clone()).with_allowed_outbound_hosts(allowed);
  let http = Arc::new(Http::register(&ctx, HttpConfig::default()).expect("register Http"));

  // 1. Custom policy with max_redirects = 22 (> cordis-http default 20): 22 hops succeed, 23 hops fail.
  let policy_22 = WasmHttpPolicy { allow_loopback: true, block_private_ips: false, max_redirects: 22, ..WasmHttpPolicy::default() };
  let svc_22 = http_client_rpc_service_with_policy(Arc::clone(&http), policy_22.clone());
  let ok_22: HttpResponse =
    rpc_call(&svc_22, &caller, "request", &HttpRequest { method: "GET".into(), url: format!("{origin}/hop/0/22"), headers: Default::default(), body: Vec::new(), timeout_ms: Some(10_000) })
      .await
      .expect("22 redirects must succeed when policy.max_redirects == 22");
  assert_eq!(ok_22.status, 200);
  assert_eq!(ok_22.body, b"done");

  let err_23 = rpc_call::<HttpRequest, HttpResponse>(
    &svc_22,
    &caller,
    "request",
    &HttpRequest { method: "GET".into(), url: format!("{origin}/hop/0/23"), headers: Default::default(), body: Vec::new(), timeout_ms: Some(10_000) },
  )
  .await
  .expect_err("23 redirects must fail when policy.max_redirects == 22");
  assert!(err_23.contains("redirect") || err_23.contains("22"), "unexpected 23-hop error: {err_23}");

  // 2. Exact low hop cap (max_redirects = 2): 2 hops succeed, 3 hops fail, disallowed redirect target still blocked.
  let policy_2 = WasmHttpPolicy { allow_loopback: true, block_private_ips: false, max_redirects: 2, ..WasmHttpPolicy::default() };
  let svc_2 = http_client_rpc_service_with_policy(Arc::clone(&http), policy_2);
  let ok_2: HttpResponse =
    rpc_call(&svc_2, &caller, "request", &HttpRequest { method: "GET".into(), url: format!("{origin}/hop/0/2"), headers: Default::default(), body: Vec::new(), timeout_ms: Some(5_000) })
      .await
      .expect("2 redirects must succeed when policy.max_redirects == 2");
  assert_eq!(ok_2.status, 200);
  assert_eq!(ok_2.body, b"done");

  let err_3 = rpc_call::<HttpRequest, HttpResponse>(
    &svc_2,
    &caller,
    "request",
    &HttpRequest { method: "GET".into(), url: format!("{origin}/hop/0/3"), headers: Default::default(), body: Vec::new(), timeout_ms: Some(5_000) },
  )
  .await
  .expect_err("3 redirects must fail when policy.max_redirects == 2");
  assert!(err_3.contains("redirect") || err_3.contains("2"), "unexpected 3-hop error: {err_3}");

  let err_forbidden = rpc_call::<HttpRequest, HttpResponse>(
    &svc_2,
    &caller,
    "request",
    &HttpRequest { method: "GET".into(), url: format!("{origin}/forbidden"), headers: Default::default(), body: Vec::new(), timeout_ms: Some(5_000) },
  )
  .await
  .expect_err("redirect to disallowed host must remain blocked");
  assert!(err_forbidden.contains("allowed_outbound_hosts") || err_forbidden.contains("denied") || err_forbidden.contains("redirect"), "unexpected forbidden redirect error: {err_forbidden}");

  // 3. WASI HTTP outbound path also honors custom max_redirects = 22 (> 20).
  let path = "/hop/0/22";
  let data = format!(r#"(data (i32.const 1024) "{authority}") (data (i32.const 1280) "{path}")"#);
  let body = format!(
    r#"(local $hdrs i32) (local $oreq i32) (local $fut i32) (local $poll i32) (local $iresp i32) (local $status i32) (local $resp i32)
       (local.set $hdrs (call $fields-new))
       (local.set $oreq (call $out-req-new (local.get $hdrs)))
       (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0)))
       (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {})))
       (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const {})))
       (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048))
       (local.set $fut (i32.load (i32.const 2056)))
       (local.set $poll (call $fut-sub (local.get $fut)))
       (call $poll-block (local.get $poll))
       (call $poll-drop (local.get $poll))
       (call $fut-get (local.get $fut) (i32.const 2048))
       (if (i32.ne (i32.load8_u (i32.const 2064)) (i32.const 0))
         (then
           (call $outparam-set (local.get $out) (i32.const 1) (i32.load8_u (i32.const 2072)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
           (return)))
       (local.set $iresp (i32.load (i32.const 2072)))
       (local.set $status (call $in-resp-status (local.get $iresp)))
       (local.set $resp (call $resp-new (call $fields-new)))
       (drop (call $resp-set-status (local.get $resp) (local.get $status)))
       (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
    authority.len(),
    path.len()
  );
  let wasi_wasm = compile_wasi_http_component(
    "wasi-redir-22",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 8192,
      outgoing_handler: true,
      data: &data,
      imports: &[
        "fields-new", "out-req-new", "out-req-set-scheme", "out-req-set-authority", "out-req-set-path", "oh-handle", "fut-sub", "fut-get", "poll-block", "poll-drop", "in-resp-status", "resp-new",
        "resp-set-status", "outparam-set",
      ],
      body: &body,
      ..Default::default()
    },
  );
  let wasi_loader = outbound_loader(WasmResourceLimits::default(), [origin]).with_http_policy(&policy_22);
  let (fiber, handle) = mount_loaded(&ctx, &wasi_loader, "wasi-redir-22", wasi_wasm).await.expect("mount wasi-redir-22");
  let wasi_resp = handle.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("WASI HTTP 22 redirects must succeed");
  assert_eq!(wasi_resp.status, 200);
  fiber.dispose().await.expect("dispose wasi-redir-22");

  server.abort();
  let _ = server.await;
}

#[cfg(feature = "wasi-http")]
#[tokio::test]
async fn wasi_http_output_stream_overflow_and_heap_exhaustion_notify_trailers() {
  use crate::common::{WasiHttpWatSpec, compile_wasi_http_component, mount_loaded, wasi_empty_streaming_get};
  use futures_util::StreamExt;
  use std::time::Duration;

  let ctx = Context::new();

  // Guest sets streaming response-outparam, takes outgoing-body.write, writes 6+6=12 bytes (exceeding max_payload_bytes=8),
  // and drops stream & body without calling finish.
  let overflow_wasm = compile_wasi_http_component(
    "trailer-notify-overflow",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 8192,
      data: r#"(data (i32.const 1024) "0123456789abcdef")"#,
      imports: &["fields-new", "resp-new", "resp-body", "body-write", "outparam-set", "stream-write", "stream-drop"],
      body: r#"(local $resp i32) (local $obody i32) (local $ostream i32)
        (local.set $resp (call $resp-new (call $fields-new)))
        (call $resp-body (local.get $resp) (i32.const 2048))
        (local.set $obody (i32.load (i32.const 2052)))
        (call $body-write (local.get $obody) (i32.const 2048))
        (local.set $ostream (i32.load (i32.const 2052)))
        (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
        (call $stream-write (local.get $ostream) (i32.const 1024) (i32.const 6) (i32.const 2048))
        (call $stream-write (local.get $ostream) (i32.const 1030) (i32.const 6) (i32.const 2048))
        (call $stream-drop (local.get $ostream))"#,
      ..Default::default()
    },
  );
  let overflow_loader = permissive_loader(WasmResourceLimits { max_payload_bytes: 8, ..WasmResourceLimits::default() });
  let (f_ovf, h_ovf) = mount_loaded(&ctx, &overflow_loader, "trailer-notify-overflow", overflow_wasm).await.expect("mount overflow");

  // 1a. Eager trailer attachment before draining body observes HttpResponseBodySize(Some(8)) immediately.
  let mut resp_eager = h_ovf.handle_wasi_http_request_streaming(wasi_empty_streaming_get("/eager", 64)).await.expect("eager streaming resp");
  let trailers_eager_rx = resp_eager.take_trailers_receiver();
  let mut saw_body_err = false;
  while let Some(item) = resp_eager.body.next().await {
    if item.is_err() {
      saw_body_err = true;
      break;
    }
  }
  assert!(saw_body_err, "overflowed streaming body must yield an error");
  let eager_outcome = tokio::time::timeout(Duration::from_secs(5), trailers_eager_rx).await.expect("eager trailer receiver must not stall").expect("trailer oneshot must not drop");
  let eager_err = eager_outcome.expect_err("eager trailer receiver must observe overflow error");
  assert!(format!("{eager_err:?}").contains("HttpResponseBodySize(Some(8))"), "expected HttpResponseBodySize(Some(8)), got {eager_err:?}");

  // 1b. Late trailer attachment after body overflow also observes HttpResponseBodySize(Some(8)) immediately.
  let mut resp_late = h_ovf.handle_wasi_http_request_streaming(wasi_empty_streaming_get("/late", 64)).await.expect("late streaming resp");
  while let Some(item) = resp_late.body.next().await {
    if item.is_err() {
      break;
    }
  }
  let trailers_late_rx = resp_late.take_trailers_receiver();
  let late_outcome = tokio::time::timeout(Duration::from_secs(5), trailers_late_rx).await.expect("late trailer receiver must not stall").expect("late trailer oneshot must not drop");
  let late_err = late_outcome.expect_err("late trailer receiver must observe prior overflow");
  assert!(format!("{late_err:?}").contains("HttpResponseBodySize(Some(8))"), "expected HttpResponseBodySize(Some(8)), got {late_err:?}");
  f_ovf.dispose().await.expect("dispose overflow");

  // 2. Host-heap exhaustion on output stream write notifies both eager and late trailer receivers with InternalError(Some(HOST_HEAP_BUDGET_ERR)).
  // Guest calls outparam-set, then blocks reading the incoming request body so the host deterministically receives `resp`
  // before the guest triggers host-heap exhaustion on the outgoing body stream.
  let heap_wasm = compile_wasi_http_component(
    "trailer-notify-heap",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 16384,
      imports: &[
        "fields-new", "req-consume", "in-body-stream", "in-stream-sub", "in-stream-read", "in-stream-drop", "poll-block", "poll-drop", "resp-new", "resp-body", "body-write", "outparam-set",
        "stream-write", "stream-drop",
      ],
      body: r#"(local $resp i32) (local $obody i32) (local $ostream i32) (local $ibody i32) (local $istream i32) (local $poll i32)
        (local.set $resp (call $resp-new (call $fields-new)))
        (call $resp-body (local.get $resp) (i32.const 2048))
        (local.set $obody (i32.load (i32.const 2052)))
        (call $body-write (local.get $obody) (i32.const 2048))
        (local.set $ostream (i32.load (i32.const 2052)))
        (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
        (call $req-consume (local.get $req) (i32.const 2100))
        (local.set $ibody (i32.load (i32.const 2104)))
        (call $in-body-stream (local.get $ibody) (i32.const 2100))
        (local.set $istream (i32.load (i32.const 2104)))
        (local.set $poll (call $in-stream-sub (local.get $istream)))
        (call $poll-block (local.get $poll))
        (call $poll-drop (local.get $poll))
        (call $in-stream-read (local.get $istream) (i64.const 16) (i32.const 2100))
        (call $in-stream-drop (local.get $istream))
        (call $stream-write (local.get $ostream) (i32.const 4096) (i32.const 1536) (i32.const 2048))
        (call $stream-write (local.get $ostream) (i32.const 4096) (i32.const 1536) (i32.const 2048))
        (call $stream-write (local.get $ostream) (i32.const 4096) (i32.const 1536) (i32.const 2048))
        (call $stream-drop (local.get $ostream))"#,
      ..Default::default()
    },
  );
  let heap_loader = permissive_loader(WasmResourceLimits { max_payload_bytes: 64 * 1024, max_wasi_http_host_bytes: 4096, ..WasmResourceLimits::default() });
  let (f_heap, h_heap) = mount_loaded(&ctx, &heap_loader, "trailer-notify-heap", heap_wasm).await.expect("mount heap");

  let gated_req = |path: &str, gate: Arc<tokio::sync::Notify>| {
    let body: cordis_http::BoxByteStream = Box::pin(futures_util::stream::once(async move {
      gate.notified().await;
      Ok::<cordis_http::Bytes, cordis_http::HttpError>(cordis_http::Bytes::from_static(b"go"))
    }));
    crate::common::wasi_streaming_request("POST", path, body, 64, None)
  };

  // 2a. Eager trailer attachment on host-heap exhaustion.
  let gate_eager = Arc::new(tokio::sync::Notify::new());
  let mut heap_eager = h_heap.handle_wasi_http_request_streaming(gated_req("/heap-eager", Arc::clone(&gate_eager))).await.expect("heap eager streaming resp");
  let heap_eager_rx = heap_eager.take_trailers_receiver();
  gate_eager.notify_one();
  while let Some(item) = heap_eager.body.next().await {
    if item.is_err() {
      break;
    }
  }
  let heap_eager_outcome = tokio::time::timeout(Duration::from_secs(5), heap_eager_rx).await.expect("heap eager trailer receiver must not stall").expect("heap eager oneshot must not drop");
  let heap_eager_err = heap_eager_outcome.expect_err("heap eager trailer receiver must observe heap exhaustion error");
  assert!(format!("{heap_eager_err:?}").contains("host heap budget exceeded"), "expected host heap budget error, got {heap_eager_err:?}");

  // 2b. Late trailer attachment after host-heap exhaustion observes aborted error immediately without stalling.
  let gate_late = Arc::new(tokio::sync::Notify::new());
  let mut heap_late = h_heap.handle_wasi_http_request_streaming(gated_req("/heap-late", Arc::clone(&gate_late))).await.expect("heap late streaming resp");
  gate_late.notify_one();
  while let Some(item) = heap_late.body.next().await {
    if item.is_err() {
      break;
    }
  }
  let heap_late_rx = heap_late.take_trailers_receiver();
  let heap_late_outcome = tokio::time::timeout(Duration::from_secs(5), heap_late_rx).await.expect("heap late trailer receiver must not stall").expect("heap late oneshot must not drop");
  let heap_late_err = heap_late_outcome.expect_err("heap late trailer receiver must observe abort error");
  assert!(matches!(heap_late_err, cordis_package_wasm::WasiHttpErrorCode::HttpResponseIncomplete), "expected HttpResponseIncomplete on late aborted attachment, got {heap_late_err:?}");
  f_heap.dispose().await.expect("dispose heap");
}

#[cfg(feature = "bridge-ssr")]
#[tokio::test]
async fn ssr_slot_failover_across_providers_and_head_hook_error_propagation() {
  use crate::common::build_static_plugin_wasm;
  use cordis_package_wasm::bridges::{SlotRenderError, SsrBridge, ssr_rpc_service};
  use cordis_package_wasm::wire::services::ssr::{FragmentBody, HeadElement, RegisterHeadHookRequest, RegisterSlotProviderRequest, SlotProviderSource};
  use cordis_package_wasm::{WasmPluginHandleSlot, WasmRpcCallerContext, encode_postcard};

  let ctx = Context::new();
  let bridge = SsrBridge::new();
  let ssr_svc = ssr_rpc_service(bridge.clone());
  let loader = default_loader().with_allowed_provides(["ssr"]);

  let trap_compiled = compile_bytes(&loader, "ssr-trap", compile_plugin("ssr-trap", PluginSpec { on_call: "(unreachable)", ..Default::default() }), CompileOptions::default()).await.unwrap();
  let bad_decode_compiled = compile_bytes(&loader, "ssr-bad-decode", build_static_plugin_wasm(b"", &[0xff, 0xff, 0xff]), CompileOptions::default()).await.unwrap();
  let provider_err_bytes = encode_postcard(&FragmentBody::Error("provider-declared-failure".into())).unwrap();
  let provider_err_compiled = compile_bytes(&loader, "ssr-prov-err", build_static_plugin_wasm(b"", &provider_err_bytes), CompileOptions::default()).await.unwrap();
  let ok_slot_bytes = encode_postcard(&"healthy-lower-priority".to_owned()).unwrap();
  let ok_slot_compiled = compile_bytes(&loader, "ssr-ok-slot", build_static_plugin_wasm(b"", &ok_slot_bytes), CompileOptions::default()).await.unwrap();
  let ok_head_bytes = encode_postcard(&vec![HeadElement::Meta { name: "author".into(), content: "cordis".into() }]).unwrap();
  let ok_head_compiled = compile_bytes(&loader, "ssr-ok-head", build_static_plugin_wasm(b"", &ok_head_bytes), CompileOptions::default()).await.unwrap();

  let (f_trap, h_trap, _) = mount_compiled(&ctx, &loader, trap_compiled, Inject::default(), None, WasmPluginConfig::default(), None).await;
  let (f_bad, h_bad, _) = mount_compiled(&ctx, &loader, bad_decode_compiled, Inject::default(), None, WasmPluginConfig::default(), None).await;
  let (f_perr, h_perr, _) = mount_compiled(&ctx, &loader, provider_err_compiled, Inject::default(), None, WasmPluginConfig::default(), None).await;
  let (f_ok_slot, h_ok_slot, _) = mount_compiled(&ctx, &loader, ok_slot_compiled, Inject::default(), None, WasmPluginConfig::default(), None).await;
  let (f_ok_head, h_ok_head, _) = mount_compiled(&ctx, &loader, ok_head_compiled, Inject::default(), None, WasmPluginConfig::default(), None).await;

  let mk_caller = |h| {
    let slot = WasmPluginHandleSlot::new();
    slot.set(h);
    WasmRpcCallerContext::host().with_context(ctx.clone()).with_plugin_handle(slot)
  };
  let (c_trap, c_bad, c_perr, c_ok_slot, c_ok_head) = (mk_caller(h_trap), mk_caller(h_bad), mk_caller(h_perr), mk_caller(h_ok_slot), mk_caller(h_ok_head));

  // 1. Multi-provider slot failover: priority 0 traps, priority 1 returns FragmentBody::Error, priority 2 succeeds.
  for (caller, priority, src) in
    [(&c_trap, 0, SlotProviderSource::Event("slot-trap".into())), (&c_perr, 1, SlotProviderSource::FragmentEvent("slot-perr".into())), (&c_ok_slot, 2, SlotProviderSource::Event("slot-ok".into()))]
  {
    ssr_svc.call_with_context(caller, "register_slot_provider", encode_postcard(&RegisterSlotProviderRequest { slot_name: "failover".into(), source: src, priority }).unwrap()).await.unwrap();
  }
  assert_eq!(bridge.try_render_slot("failover", &[]).await.unwrap().as_deref(), Some("healthy-lower-priority"));

  // 2. When all providers fail, try_render_slot returns the highest-priority error.
  for (caller, priority, src) in [(&c_trap, 0, SlotProviderSource::Event("all-fail-trap".into())), (&c_bad, 1, SlotProviderSource::FragmentEvent("all-fail-bad".into()))] {
    ssr_svc.call_with_context(caller, "register_slot_provider", encode_postcard(&RegisterSlotProviderRequest { slot_name: "all-fail".into(), source: src, priority }).unwrap()).await.unwrap();
  }
  let all_fail_err = bridge.try_render_slot("all-fail", &[]).await.expect_err("all failing providers must return Err");
  assert!(matches!(all_fail_err, SlotRenderError::Invocation(_)), "expected highest-priority Invocation error, got: {all_fail_err:?}");

  // 3. Fallible head hook collection propagates trap and decode errors while keeping healthy elements.
  for (caller, priority, ev) in [(&c_trap, 0, "head-trap"), (&c_ok_head, 1, "head-ok"), (&c_bad, 2, "head-bad-decode")] {
    ssr_svc.call_with_context(caller, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { event_name: ev.into(), priority }).unwrap()).await.unwrap();
  }
  let (els, errs) = bridge.collect_head_elements_with_errors("/home", "Home").await;
  assert_eq!(els, vec![HeadElement::Meta { name: "author".into(), content: "cordis".into() }]);
  assert_eq!(errs.len(), 2, "expected trap and decode errors, got: {errs:?}");
  assert_eq!(errs[0].event_name, "head-trap");
  assert_eq!(errs[1].event_name, "head-bad-decode");
  assert_eq!(bridge.collect_head_elements("/home", "Home").await, els);

  for f in [f_trap, f_bad, f_perr, f_ok_slot, f_ok_head] {
    f.dispose().await.unwrap();
  }
}

#[test]
fn messaging_topic_matcher_prunes_redundant_wildcards_and_deduplicates_exact_topics() {
  use cordis_package_wasm::MessagingTopicMatcher;

  let mut a_patterns = vec!["a.>".to_owned(), "exact.shared".to_owned()];
  let mut b_patterns = vec!["a.>".to_owned(), "exact.shared".to_owned()];
  for i in 0..100 {
    a_patterns.push(format!("a.sub{i}.*"));
    a_patterns.push(format!("a.sub{i}.leaf"));
    b_patterns.push(format!("a.sub{i}.*"));
    b_patterns.push(format!("a.sub{i}.leaf"));
  }
  let a = MessagingTopicMatcher::compile(a_patterns.iter().map(String::as_str)).expect("build matcher a");
  let b = MessagingTopicMatcher::compile(b_patterns.iter().map(String::as_str)).expect("build matcher b");

  let clamped = a.try_clamp_to(&b).expect("overlapping wildcard allowlists must prune redundant descendants instead of exceeding 256-pattern cap");
  assert_eq!(clamped.len(), 2, "expected only `a.>` and `exact.shared`, got len={}", clamped.len());
  assert!(clamped.is_allowed("a.sub50.leaf"));
  assert!(clamped.is_allowed("a.deep.nested.topic"));
  assert!(clamped.is_allowed("exact.shared"));
  assert!(!clamped.is_allowed("b.other"));

  let wide = MessagingTopicMatcher::compile(["a.>"]).unwrap();
  let narrow = MessagingTopicMatcher::compile(["a.x.>", "a.x.y.*", "a.x.y.z", "a.exact"]).unwrap();
  let asym = wide.try_clamp_to(&narrow).expect("asymmetric clamp");
  assert_eq!(asym.len(), 2, "expected `a.x.>` and `a.exact`, got len={}", asym.len());
  assert!(asym.is_allowed("a.x.anything.here"));
  assert!(asym.is_allowed("a.exact"));
  assert!(!asym.is_allowed("a.other.topic"));
}

#[tokio::test]
async fn component_dependency_composition_direct_transitive_and_error_cases() {
  use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, OK_UNIT_WAT, mem_mod_wat};
  use cordis_package_wasm::WasmComponentDependency;

  let leaf_wat = r#"(component
    (core module $m
      (func (export "base-val") (result i32) (i32.const 20))
    )
    (core instance $i (instantiate $m))
    (func $base_val (result u32) (canon lift (core func $i "base-val")))
    (instance $exp (export "base-val" (func $base_val)))
    (export "acme:test/base@0.1.0" (instance $exp))
  )"#;
  let leaf_wasm = wat::parse_str(leaf_wat).expect("parse leaf component");

  let mid_wat = r#"(component
    (import "acme:test/base@0.1.0" (instance $base
      (export "base-val" (func (result u32)))
    ))
    (alias export $base "base-val" (func $base_val_f))
    (core func $c_base_val (canon lower (func $base_val_f)))
    (core module $m
      (import "b" "base-val" (func $base_val (result i32)))
      (func (export "add-base") (param $x i32) (result i32)
        (i32.add (call $base_val) (local.get $x)))
    )
    (core instance $i (instantiate $m (with "b" (instance (export "base-val" (func $c_base_val))))))
    (func $add_base (param "x" u32) (result u32) (canon lift (core func $i "add-base")))
    (instance $exp (export "add-base" (func $add_base)))
    (export "acme:test/math@0.1.0" (instance $exp))
  )"#;
  let mid_wasm = wat::parse_str(mid_wat).expect("parse mid component");

  let mem = mem_mod_wat(2, 4096, "");
  let root_wat = format!(
    r#"(component
      (import "acme:test/math@0.1.0" (instance $math
        (export "add-base" (func (param "x" u32) (result u32)))
      ))
      (alias export $math "add-base" (func $add_base_f))
      (core func $c_add_base (canon lower (func $add_base_f)))
      {mem}
      (core module $guest
        (import "m" "memory" (memory 1))
        (import "m" "realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
        (import "math" "add-base" (func $add_base (param i32) (result i32)))
        (func $ok_unit (result i32) {OK_UNIT_WAT})
        (func (export "apply") (param i32 i32) (result i32) (call $ok_unit))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (call $ok_unit))
        (func (export "dispose"))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
          (local $sum i32)
          (local.set $sum (call $add_base (i32.const 22)))
          (i32.store (i32.const 2048) (local.get $sum))
          (i32.store8 (i32.const 512) (i32.const 0))
          (i32.store (i32.const 516) (i32.const 2048))
          (i32.store (i32.const 520) (i32.const 4))
          (i32.const 512))
      )
      (core instance $impl_inst (instantiate $guest
        (with "m" (instance $mem_inst))
        (with "math" (instance (export "add-base" (func $c_add_base))))
      ))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let root_wasm = wat::parse_str(&root_wat).expect("parse root component");

  // 1. Transitive composition (root -> mid -> leaf) executes end-to-end and returns 20 + 22 = 42.
  let loader =
    permissive_loader(WasmResourceLimits::default()).with_dependency(WasmComponentDependency::new("leaf", leaf_wasm.clone())).with_dependency(WasmComponentDependency::new("mid", mid_wasm.clone()));
  let compiled = compile_bytes(&loader, "composed-root", root_wasm.clone(), CompileOptions::default()).await.expect("compile composed root");
  let ctx = Context::new();
  let (fiber, handle, _) = mount_compiled(&ctx, &loader, compiled, Inject::default(), None, WasmPluginConfig::default(), None).await;
  let out = handle.call_service("math", "compute", Vec::new()).await.expect("composed call must succeed");
  assert_eq!(out, 42u32.to_le_bytes().to_vec());
  let _ = fiber.dispose().await;

  // 2. Duplicate provider for the same interface is rejected clearly.
  let dup_loader = permissive_loader(WasmResourceLimits::default()).with_dependencies([WasmComponentDependency::new("leaf-1", leaf_wasm.clone()), WasmComponentDependency::new("leaf-2", leaf_wasm)]);
  let dup_err = match dup_loader.compile(cordis_package_wasm::WasmSource::bytes("root", root_wasm.clone()), CompileOptions::default()).await {
    Err(err) => err.to_string(),
    Ok(_) => panic!("duplicate provider must fail"),
  };
  assert!(dup_err.contains("duplicate"), "unexpected duplicate provider error: {dup_err}");

  // 3. Cyclic dependency graph (cyc_a <-> cyc_b) is detected and rejected.
  let cyc_a = wat::parse_str(
    r#"(component
      (import "acme:test/b@0.1.0" (instance $b (export "f" (func (result u32)))))
      (core module $m (func (export "f") (result i32) (i32.const 1)))
      (core instance $i (instantiate $m))
      (func $f (result u32) (canon lift (core func $i "f")))
      (instance $e (export "f" (func $f)))
      (export "acme:test/a@0.1.0" (instance $e))
    )"#,
  )
  .expect("parse cyc_a");
  let cyc_b = wat::parse_str(
    r#"(component
      (import "acme:test/a@0.1.0" (instance $a (export "f" (func (result u32)))))
      (core module $m (func (export "f") (result i32) (i32.const 2)))
      (core instance $i (instantiate $m))
      (func $f (result u32) (canon lift (core func $i "f")))
      (instance $e (export "f" (func $f)))
      (export "acme:test/b@0.1.0" (instance $e))
    )"#,
  )
  .expect("parse cyc_b");
  let cyc_root = wat::parse_str(format!(
    r#"(component
      (import "acme:test/a@0.1.0" (instance $a (export "f" (func (result u32)))))
      {mem}
      (core module $guest
        (import "m" "memory" (memory 1))
        (import "m" "realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
        (func $ok_unit (result i32) {OK_UNIT_WAT})
        (func (export "apply") (param i32 i32) (result i32) (call $ok_unit))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (call $ok_unit))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (call $ok_unit))
        (func (export "dispose"))
      )
      (core instance $impl_inst (instantiate $guest (with "m" (instance $mem_inst))))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  ))
  .expect("parse cyc_root");
  let cyc_loader = permissive_loader(WasmResourceLimits::default()).with_dependencies([WasmComponentDependency::new("cyc-a", cyc_a), WasmComponentDependency::new("cyc-b", cyc_b)]);
  let cyc_err = match cyc_loader.compile(cordis_package_wasm::WasmSource::bytes("cyc-root", cyc_root), CompileOptions::default()).await {
    Err(err) => err.to_string(),
    Ok(_) => panic!("cyclic dependencies must fail"),
  };
  assert!(cyc_err.contains("cyclic"), "unexpected cycle error: {cyc_err}");
}

#[tokio::test]
async fn composed_dependencies_enforce_size_trust_ledger_ceilings_budget_and_cache_eviction() {
  use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, OK_UNIT_WAT, mem_mod_wat};
  use cordis_integrity::{MlDsa65Keypair, TrustStore};
  use cordis_package_wasm::{ComponentOptions, WasmCapabilityCeilingPolicy, WasmCapabilitySet, WasmComponentDependency, WasmPluginLoader, WasmSource, WasmTrustPolicy, sign_wasm_artifact};
  use std::collections::HashMap;

  let leaf_wasm = wat::parse_str(
    r#"(component
      (core module $m
        (func (export "base") (result i32) (i32.const 42))
      )
      (core instance $i (instantiate $m))
      (func $base (result u32) (canon lift (core func $i "base")))
      (instance $exp (export "base" (func $base)))
      (export "acme:test/leaf@0.1.0" (instance $exp))
    )"#,
  )
  .expect("parse leaf component");
  let mem = mem_mod_wat(1, 4096, "");
  let root_wasm = wat::parse_str(format!(
    r#"(component
      (import "acme:test/leaf@0.1.0" (instance $leaf (export "base" (func (result u32)))))
      {mem}
      (alias export $leaf "base" (func $base_f))
      (core func $c_base (canon lower (func $base_f)))
      (core module $guest
        (import "m" "memory" (memory 1))
        (import "m" "realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
        (import "leaf" "base" (func $base (result i32)))
        (func $ok_unit (result i32) {OK_UNIT_WAT})
        (func (export "apply") (param i32 i32) (result i32) (call $ok_unit))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (call $ok_unit))
        (func (export "dispose"))
        (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
          (local $v i32)
          (local.set $v (call $base))
          (i32.store (i32.const 2048) (local.get $v))
          (i32.store8 (i32.const 512) (i32.const 0))
          (i32.store (i32.const 516) (i32.const 2048))
          (i32.store (i32.const 520) (i32.const 4))
          (i32.const 512))
      )
      (core instance $impl_inst (instantiate $guest
        (with "m" (instance $mem_inst))
        (with "leaf" (instance (export "base" (func $c_base))))
      ))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  ))
  .expect("parse root component");

  // 1. Oversized dependency is rejected against max_wasm_module_bytes.
  let tiny_limits = WasmResourceLimits { max_wasm_module_bytes: 16, ..WasmResourceLimits::default() };
  let size_loader = permissive_loader(tiny_limits).with_dependency(WasmComponentDependency::new("leaf-big", leaf_wasm.clone()));
  let size_err = match size_loader.compile(WasmSource::bytes("root-big", root_wasm.clone()), CompileOptions::default()).await {
    Err(err) => err.to_string(),
    Ok(_) => panic!("oversized dependency must be rejected"),
  };
  assert!(size_err.contains("exceeds max_wasm_module_bytes") || size_err.contains("exceeds"), "unexpected size error: {size_err}");

  // 2. Strict trust mode requires signed dependencies, records ledger events, and revalidates key revocation.
  let root_kp = MlDsa65Keypair::generate().expect("root keypair");
  let dep_kp = MlDsa65Keypair::generate().expect("dep keypair");
  let trust = TrustStore::new().with_key(root_kp.public_key().clone()).with_key(dep_kp.public_key().clone());
  let root_env = sign_wasm_artifact(root_kp.secret_key(), &root_wasm, Some("strict-root".into()), None).expect("sign root");
  let dep_env = sign_wasm_artifact(dep_kp.secret_key(), &leaf_wasm, Some("signed-leaf".into()), None).expect("sign dep");

  // Unsigned dependency under Strict mode must fail and emit a wasm.rejected ledger entry.
  let strict_unsigned = WasmPluginLoader::with_defaults()
    .expect("loader")
    .with_trust_store(trust.clone())
    .with_trust_policy(WasmTrustPolicy::Strict)
    .with_dependency(WasmComponentDependency::new("unsigned-leaf", leaf_wasm.clone()));
  let unsigned_err = match strict_unsigned.compile(WasmSource::bytes("strict-root", root_wasm.clone()), CompileOptions::new().with_envelope(root_env.clone())).await {
    Err(err) => err.to_string(),
    Ok(_) => panic!("unsigned dependency must fail under Strict mode"),
  };
  assert!(unsigned_err.contains("unsigned-leaf") && unsigned_err.contains("strict"), "unexpected strict error: {unsigned_err}");
  assert!(strict_unsigned.ledger_snapshot().iter().any(|e| e.kind == "wasm.rejected"));

  // Signed dependency under Strict mode succeeds, emits wasm.load/wasm.unload, and fails on re-instantiation after key revocation.
  let strict_signed = WasmPluginLoader::with_defaults()
    .expect("loader")
    .with_trust_store(trust.clone())
    .with_trust_policy(WasmTrustPolicy::Strict)
    .with_dependency(WasmComponentDependency::new("signed-leaf", leaf_wasm.clone()).with_envelope(dep_env.clone()));
  let compiled = strict_signed
    .compile(WasmSource::bytes("strict-root", root_wasm.clone()), CompileOptions::new().with_envelope(root_env.clone()))
    .await
    .expect("signed composition must compile")
    .expect("compiled plugin");

  let ctx = Context::new();
  let (fiber, handle, _) = mount_compiled(&ctx, &strict_signed, compiled.clone(), Inject::default(), None, WasmPluginConfig::default(), None).await;
  let out = handle.call_service("math", "compute", Vec::new()).await.expect("composed call succeeds");
  assert_eq!(out, 42u32.to_le_bytes().to_vec());
  assert_eq!(strict_signed.ledger_snapshot().iter().filter(|e| e.kind == "wasm.load").count(), 2);
  fiber.dispose().await.expect("dispose");
  assert_eq!(strict_signed.ledger_snapshot().iter().filter(|e| e.kind == "wasm.unload").count(), 2);
  strict_signed.verify_ledger().expect("ledger chain must remain valid");

  // Revoke dependency signer key; instantiating the cached CompiledWasmPlugin must now fail.
  let mut revoked_trust = trust;
  revoked_trust.revoke(dep_kp.public_key().key_id());
  let strict_revoked = WasmPluginLoader::with_defaults().expect("loader").with_trust_store(revoked_trust).with_trust_policy(WasmTrustPolicy::Strict);
  let revoked_err = match strict_revoked.into_component(compiled, ComponentOptions::default()) {
    Err(err) => err.to_string(),
    Ok(_) => panic!("revoked dependency signer must block instantiation"),
  };
  assert!(revoked_err.contains("revoked"), "unexpected revocation error: {revoked_err}");

  // 3. Per-plugin capability ceiling on a dependency genuinely denies host capabilities attempted by the dependency.
  let emit_leaf_wasm = wat::parse_str(format!(
    r#"(component
      (import "cordis:plugin/host@1.0.0" (instance $host
        (export "emit" (func (param "topic" string) (param "payload" (list u8)) (result (result u32 (error string)))))
      ))
      (alias export $host "emit" (func $emit))
      {mem}
      (core func $c_emit (canon lower (func $emit) (memory $memory) (realloc $realloc)))
      (core module $m
        (import "m" "memory" (memory 1))
        (import "h" "emit" (func $emit (param i32 i32 i32 i32 i32)))
        (data (i32.const 64) "denied.event")
        (func (export "base") (result i32)
          (call $emit (i32.const 64) (i32.const 12) (i32.const 0) (i32.const 0) (i32.const 256))
          (i32.load8_u (i32.const 256))
        )
      )
      (core instance $i (instantiate $m
        (with "m" (instance $mem_inst))
        (with "h" (instance (export "emit" (func $c_emit))))
      ))
      (func $base (result u32) (canon lift (core func $i "base")))
      (instance $exp (export "base" (func $base)))
      (export "acme:test/leaf@0.1.0" (instance $exp))
    )"#,
    mem = mem_mod_wat(1, 1024, ""),
  ))
  .expect("parse emit leaf");

  let ceiling_policy = WasmCapabilityCeilingPolicy::per_plugin(HashMap::from([("clamped-leaf".to_owned(), WasmCapabilitySet::deny_all())]));
  let ceiling_loader = permissive_loader(WasmResourceLimits::default())
    .with_allowed_events(["allowed.event", "denied.event"])
    .with_capability_ceiling(ceiling_policy)
    .with_dependency(WasmComponentDependency::new("clamped-leaf", emit_leaf_wasm));
  let clamped_compiled = compile_bytes(&ceiling_loader, "clamped-root", root_wasm.clone(), CompileOptions::default()).await.expect("compile clamped");
  let clamped_ctx = Context::new();
  let (clamped_fiber, clamped_handle, _) = mount_compiled(&clamped_ctx, &ceiling_loader, clamped_compiled, Inject::default(), None, WasmPluginConfig::default(), None).await;
  // emit returns Result<u32, String>: discriminant 1 means Err (CapabilityDenied), whereas 0 means Ok.
  assert_eq!(
    clamped_handle.call_service("math", "compute", Vec::new()).await.unwrap(),
    1u32.to_le_bytes().to_vec(),
    "clamped dependency must receive Err (discriminant 1) when attempting denied emit"
  );
  clamped_fiber.dispose().await.expect("dispose clamped");

  // 3b. Dependency security: fuel exhaustion, epoch interruption, memory exhaustion, and trap recovery/cleanup.
  use cordis_package_wasm::WasmTrapKind;
  use std::time::Duration;
  let fault_leaf_wasm = wat::parse_str(
    r#"(component
      (core module $m
        (memory 1)
        (func (export "val") (result i32) (i32.const 41))
        (func (export "spin") (result i32) (loop $l (br $l)) (i32.const 0))
        (func (export "oom") (result i32) (memory.grow (i32.const 512)))
        (func (export "trap") (result i32) (unreachable))
      )
      (core instance $i (instantiate $m))
      (func $val (result u32) (canon lift (core func $i "val")))
      (func $spin (result u32) (canon lift (core func $i "spin")))
      (func $oom (result s32) (canon lift (core func $i "oom")))
      (func $trap (result u32) (canon lift (core func $i "trap")))
      (instance $exp
        (export "val" (func $val))
        (export "spin" (func $spin))
        (export "oom" (func $oom))
        (export "trap" (func $trap))
      )
      (export "acme:comp/fault-leaf@0.1.0" (instance $exp))
    )"#,
  )
  .expect("parse fault leaf");

  let fault_root_wasm = wat::parse_str(format!(
    r#"(component
      (import "acme:comp/fault-leaf@0.1.0" (instance $leaf
        (export "val" (func (result u32)))
        (export "spin" (func (result u32)))
        (export "oom" (func (result s32)))
        (export "trap" (func (result u32)))
      ))
      (alias export $leaf "val" (func $val))
      (alias export $leaf "spin" (func $spin))
      (alias export $leaf "oom" (func $oom))
      (alias export $leaf "trap" (func $trap))
      {mem}
      (core func $c_val (canon lower (func $val)))
      (core func $c_spin (canon lower (func $spin)))
      (core func $c_oom (canon lower (func $oom)))
      (core func $c_trap (canon lower (func $trap)))
      (core module $guest
        (import "m" "memory" (memory 1))
        (import "l" "val" (func $val (result i32)))
        (import "l" "spin" (func $spin (result i32)))
        (import "l" "oom" (func $oom (result i32)))
        (import "l" "trap" (func $trap (result i32)))
        (func (export "apply") (param i32 i32) (result i32) {ok})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {ok})
        (func (export "dispose"))
        (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
          (local $first i32)
          (local $res i32)
          (local.set $first (i32.load8_u (local.get $mp)))
          (if (i32.eq (local.get $first) (i32.const 115)) ;; 's' -> spin
            (then (local.set $res (call $spin)))
            (else
              (if (i32.eq (local.get $first) (i32.const 111)) ;; 'o' -> oom
                (then (local.set $res (call $oom)))
                (else
                  (if (i32.eq (local.get $first) (i32.const 116)) ;; 't' -> trap
                    (then (local.set $res (call $trap)))
                    (else (local.set $res (call $val)))
                  )
                )
              )
            )
          )
          (i32.store (i32.const 256) (local.get $res))
          (i32.store8 (i32.const 512) (i32.const 0))
          (i32.store (i32.const 516) (i32.const 256))
          (i32.store (i32.const 520) (i32.const 4))
          (i32.const 512)
        )
      )
      (core instance $impl_inst (instantiate $guest
        (with "m" (instance $mem_inst))
        (with "l" (instance
          (export "val" (func $c_val))
          (export "spin" (func $c_spin))
          (export "oom" (func $c_oom))
          (export "trap" (func $c_trap))
        ))
      ))
      {lifts}
    )"#,
    mem = mem_mod_wat(1, 1024, ""),
    ok = OK_UNIT_WAT,
    lifts = GUEST_LIFTS_AND_EXPORT_WAT,
  ))
  .expect("parse fault root");

  // Fuel exhaustion, memory exhaustion, and trap cleanup inside dependency.
  let sec_limits = WasmResourceLimits { initial_fuel: Some(50_000), max_memory_bytes: 2 * 1024 * 1024, ..WasmResourceLimits::default() };
  let sec_loader = permissive_loader(sec_limits).with_dependency(WasmComponentDependency::new("fault-leaf", fault_leaf_wasm.clone()));
  let sec_compiled = compile_bytes(&sec_loader, "fault-root", fault_root_wasm.clone(), CompileOptions::default()).await.expect("compile fault");
  let sec_ctx = Context::new();
  let (sec_fiber, sec_handle, _) = mount_compiled(&sec_ctx, &sec_loader, sec_compiled, Inject::default(), None, WasmPluginConfig::default(), None).await;
  let fuel_err = sec_handle.call_service("sec", "spin", Vec::new()).await.expect_err("dep infinite loop must exhaust fuel");
  assert!(matches!(fuel_err.trap_kind(), Some(WasmTrapKind::OutOfFuel { .. })), "expected OutOfFuel in dep, got: {fuel_err:?}");
  // Memory grow of 512 pages (32 MiB) exceeds 2 MiB max_memory_bytes -> trapped with MemoryLimitExceeded.
  let oom_err = sec_handle.call_service("sec", "oom", Vec::new()).await.expect_err("dep memory.grow past limit must trap");
  assert!(matches!(oom_err.trap_kind(), Some(WasmTrapKind::MemoryLimitExceeded { .. })), "expected MemoryLimitExceeded in dep, got: {oom_err:?}");
  let trap_err = sec_handle.call_service("sec", "trap", Vec::new()).await.expect_err("dep unreachable must trap");
  assert!(matches!(trap_err.trap_kind(), Some(WasmTrapKind::Unreachable)), "expected Unreachable trap in dep, got: {trap_err:?}");
  // After trap cleanup, a subsequent call recovers cleanly on a fresh instance.
  assert_eq!(sec_handle.call_service("sec", "val", Vec::new()).await.unwrap(), 41u32.to_le_bytes().to_vec());
  sec_fiber.dispose().await.expect("dispose sec");

  // Epoch interruption inside dependency.
  let epoch_limits = WasmResourceLimits { initial_fuel: None, epoch_tick_interval: Some(Duration::from_millis(5)), epoch_deadline: Some(2), ..WasmResourceLimits::default() };
  let epoch_loader = permissive_loader(epoch_limits).with_dependency(WasmComponentDependency::new("epoch-leaf", fault_leaf_wasm));
  let epoch_compiled = compile_bytes(&epoch_loader, "epoch-root", fault_root_wasm, CompileOptions::default()).await.expect("compile epoch");
  let epoch_ctx = Context::new();
  let (epoch_fiber, epoch_handle, _) = mount_compiled(&epoch_ctx, &epoch_loader, epoch_compiled, Inject::default(), None, WasmPluginConfig::default(), None).await;
  let epoch_err = epoch_handle.call_service("sec", "spin", Vec::new()).await.expect_err("dep infinite loop must be interrupted by epoch");
  assert!(matches!(epoch_err.trap_kind(), Some(WasmTrapKind::EpochInterrupted { .. })), "expected EpochInterrupted in dep, got: {epoch_err:?}");
  epoch_fiber.dispose().await.expect("dispose epoch");

  // 4. forward_dep_func enforces max_host_calls metering across composed dependency calls.
  let metered_limits = WasmResourceLimits { max_host_calls: Some(0), ..WasmResourceLimits::default() };
  let metered_loader = permissive_loader(metered_limits).with_dependency(WasmComponentDependency::new("metered-leaf", leaf_wasm.clone()));
  let metered_compiled = compile_bytes(&metered_loader, "metered-root", root_wasm.clone(), CompileOptions::default()).await.expect("compile metered");
  let metered_ctx = Context::new();
  let (metered_fiber, metered_handle, _) = mount_compiled(&metered_ctx, &metered_loader, metered_compiled, Inject::default(), None, WasmPluginConfig::default(), None).await;
  let metered_err = metered_handle.call_service("math", "compute", Vec::new()).await.expect_err("dep call must be metered by max_host_calls");
  assert!(metered_err.to_string().contains("host call"), "unexpected metering error: {metered_err}");
  metered_fiber.dispose().await.expect("dispose metered");

  // 5. evict_cached_component(&dep_bytes) and evict_cached_component(&root_bytes) both evict composed cache entries.
  let cache_loader = permissive_loader(WasmResourceLimits::default()).with_dependency(WasmComponentDependency::new("cached-leaf", leaf_wasm.clone()));
  let _ = compile_bytes(&cache_loader, "cached-root", root_wasm.clone(), CompileOptions::default()).await.expect("compile cached");
  assert!(cache_loader.cached_component_count() >= 1);
  assert!(cache_loader.evict_cached_component(&leaf_wasm), "evicting dependency bytes must evict composed entry");
  assert_eq!(cache_loader.cached_component_count(), 0);

  let _ = compile_bytes(&cache_loader, "cached-root", root_wasm.clone(), CompileOptions::default()).await.expect("recompile cached");
  assert!(cache_loader.cached_component_count() >= 1);
  assert!(cache_loader.evict_cached_component(&root_wasm), "evicting root bytes must evict composed entry");
  assert_eq!(cache_loader.cached_component_count(), 0);
}

#[tokio::test]
async fn verified_composition_hardening_provenance_limits_reserved_prefixes_topo_and_manifest() {
  use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, OK_UNIT_WAT, mem_mod_wat};
  use cordis_integrity::{KeyRoles, MlDsa65Keypair, TrustStore};
  use cordis_package_wasm::{
    ComponentOptions, DEFAULT_SLSA_BUILD_TYPE, DEFAULT_SLSA_BUILDER_ID, SlsaProvenancePolicy, WasmComponentDependency, WasmManifestDependency, WasmPluginLoader, WasmPluginManifest, WasmSource,
    WasmTrustPolicy, manifest_canonical_digest, sign_wasm_artifact, sign_wasm_slsa_provenance,
  };
  use std::collections::BTreeMap;

  let leaf_wasm = wat::parse_str(
    r#"(component
      (core module $m
        (func (export "base") (result i32) (i32.const 10))
      )
      (core instance $i (instantiate $m))
      (func $base (result u32) (canon lift (core func $i "base")))
      (instance $exp (export "base" (func $base)))
      (export "acme:hardening/leaf@0.1.0" (instance $exp))
    )"#,
  )
  .expect("parse leaf");

  let mid_wasm = wat::parse_str(
    r#"(component
      (import "acme:hardening/leaf@0.1.0" (instance $leaf (export "base" (func (result u32)))))
      (alias export $leaf "base" (func $base_f))
      (core func $c_base (canon lower (func $base_f)))
      (core module $m
        (import "l" "base" (func $base (result i32)))
        (func (export "step") (result i32) (i32.add (call $base) (i32.const 5)))
      )
      (core instance $i (instantiate $m (with "l" (instance (export "base" (func $c_base))))))
      (func $step (result u32) (canon lift (core func $i "step")))
      (instance $exp (export "step" (func $step)))
      (export "acme:hardening/mid@0.1.0" (instance $exp))
    )"#,
  )
  .expect("parse mid");

  let unused_dep_wasm = wat::parse_str(
    r#"(component
      (core module $m (func (export "noop") (result i32) (i32.const 0)))
      (core instance $i (instantiate $m))
      (func $noop (result u32) (canon lift (core func $i "noop")))
      (instance $exp (export "noop" (func $noop)))
      (export "acme:hardening/unused@0.1.0" (instance $exp))
    )"#,
  )
  .expect("parse unused dep");

  let mem = mem_mod_wat(1, 4096, "");
  let root_wasm = wat::parse_str(format!(
    r#"(component
      (import "acme:hardening/mid@0.1.0" (instance $mid (export "step" (func (result u32)))))
      {mem}
      (alias export $mid "step" (func $step_f))
      (core func $c_step (canon lower (func $step_f)))
      (core module $guest
        (import "m" "memory" (memory 1))
        (import "m" "realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
        (import "mid" "step" (func $step (result i32)))
        (func $ok_unit (result i32) {OK_UNIT_WAT})
        (func (export "apply") (param i32 i32) (result i32) (call $ok_unit))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (call $ok_unit))
        (func (export "dispose"))
        (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
          (local $v i32)
          (local.set $v (call $step))
          (i32.store (i32.const 2048) (local.get $v))
          (i32.store8 (i32.const 512) (i32.const 0))
          (i32.store (i32.const 516) (i32.const 2048))
          (i32.store (i32.const 520) (i32.const 4))
          (i32.const 512))
      )
      (core instance $impl_inst (instantiate $guest
        (with "m" (instance $mem_inst))
        (with "mid" (instance (export "step" (func $c_step))))
      ))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  ))
  .expect("parse root");

  // 1. SLSA provenance enforcement on composed dependencies + revocation revalidation on into_component.
  let root_kp = MlDsa65Keypair::generate().expect("root kp");
  let dep_kp = MlDsa65Keypair::generate().expect("dep kp");
  let dep_prov_kp = MlDsa65Keypair::generate().expect("dep prov kp");
  let mut trust = TrustStore::new();
  trust.insert_with_roles(root_kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  trust.insert_with_roles(dep_kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  let dep_prov_key_id = trust.insert_with_roles(dep_prov_kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();

  let prov_policy = SlsaProvenancePolicy::new().allow_builder(DEFAULT_SLSA_BUILDER_ID).allow_build_type(DEFAULT_SLSA_BUILD_TYPE);
  let root_env = sign_wasm_artifact(root_kp.secret_key(), &root_wasm, Some("prov-root".into()), None).unwrap();
  let root_prov = sign_wasm_slsa_provenance(root_kp.secret_key(), &root_wasm, "prov-root", DEFAULT_SLSA_BUILDER_ID, DEFAULT_SLSA_BUILD_TYPE, BTreeMap::new(), Vec::new()).unwrap();
  let leaf_env = sign_wasm_artifact(dep_kp.secret_key(), &leaf_wasm, Some("prov-leaf".into()), None).unwrap();
  let leaf_prov = sign_wasm_slsa_provenance(dep_prov_kp.secret_key(), &leaf_wasm, "prov-leaf", DEFAULT_SLSA_BUILDER_ID, DEFAULT_SLSA_BUILD_TYPE, BTreeMap::new(), Vec::new()).unwrap();
  let mid_env = sign_wasm_artifact(dep_kp.secret_key(), &mid_wasm, Some("prov-mid".into()), None).unwrap();
  let mid_prov = sign_wasm_slsa_provenance(dep_prov_kp.secret_key(), &mid_wasm, "prov-mid", DEFAULT_SLSA_BUILDER_ID, DEFAULT_SLSA_BUILD_TYPE, BTreeMap::new(), Vec::new()).unwrap();

  // Missing provenance on a dependency must fail and record wasm.rejected.
  let missing_prov_loader =
    WasmPluginLoader::with_defaults().expect("loader").with_trust_store(trust.clone()).with_trust_policy(WasmTrustPolicy::Strict).with_provenance_policy(prov_policy.clone()).with_dependencies([
      WasmComponentDependency::new("prov-leaf", leaf_wasm.clone()).with_envelope(leaf_env.clone()),
      WasmComponentDependency::new("prov-mid", mid_wasm.clone()).with_envelope(mid_env.clone()).with_provenance(mid_prov.clone()),
    ]);
  let missing_prov_err = missing_prov_loader
    .compile(WasmSource::bytes("prov-root", root_wasm.clone()), CompileOptions::new().with_envelope(root_env.clone()).with_provenance(root_prov.clone()))
    .await
    .err()
    .expect("dependency missing SLSA provenance must fail");
  assert!(missing_prov_err.to_string().contains("provenance"), "unexpected missing dep provenance error: {missing_prov_err}");
  assert!(missing_prov_loader.ledger_snapshot().iter().any(|e| e.kind == "wasm.rejected"));

  // Valid provenance on all components succeeds, and revoking ONLY the dep provenance key rejects cached into_component.
  let valid_prov_loader =
    WasmPluginLoader::with_defaults().expect("loader").with_trust_store(trust.clone()).with_trust_policy(WasmTrustPolicy::Strict).with_provenance_policy(prov_policy.clone()).with_dependencies([
      WasmComponentDependency::new("prov-leaf", leaf_wasm.clone()).with_envelope(leaf_env).with_provenance(leaf_prov),
      WasmComponentDependency::new("prov-mid", mid_wasm.clone()).with_envelope(mid_env).with_provenance(mid_prov),
    ]);
  let prov_compiled = valid_prov_loader
    .compile(WasmSource::bytes("prov-root", root_wasm.clone()), CompileOptions::new().with_envelope(root_env).with_provenance(root_prov))
    .await
    .expect("valid provenance composition must compile")
    .expect("compiled plugin");
  let mut revoked_prov_trust = trust;
  revoked_prov_trust.revoke(dep_prov_key_id);
  let revoked_prov_loader = WasmPluginLoader::with_defaults().expect("loader").with_trust_store(revoked_prov_trust).with_trust_policy(WasmTrustPolicy::Strict).with_provenance_policy(prov_policy);
  let revoked_prov_err = revoked_prov_loader.into_component(prov_compiled, ComponentOptions::default()).err().expect("revoked dependency provenance signer must block cached into_component");
  assert!(revoked_prov_err.to_string().contains("revoked"), "unexpected revoked dep provenance error: {revoked_prov_err}");

  // 2. Aggregate max_wasm_module_bytes: each component fits individually, but root + deps exceeds the limit.
  let single_max = root_wasm.len().max(leaf_wasm.len()).max(mid_wasm.len());
  let total_bytes = root_wasm.len() + leaf_wasm.len() + mid_wasm.len();
  assert!(single_max < total_bytes);
  let agg_limits = WasmResourceLimits { max_wasm_module_bytes: total_bytes - 1, ..WasmResourceLimits::default() };
  let agg_loader = permissive_loader(agg_limits).with_dependencies([WasmComponentDependency::new("leaf", leaf_wasm.clone()), WasmComponentDependency::new("mid", mid_wasm.clone())]);
  let agg_err = agg_loader.compile(WasmSource::bytes("agg-root", root_wasm.clone()), CompileOptions::default()).await.err().expect("aggregate size exceeding max_wasm_module_bytes must fail");
  assert!(agg_err.to_string().contains(&total_bytes.to_string()) && agg_err.to_string().contains("exceeds maximum allowed size"), "unexpected aggregate size error: {agg_err}");

  // 3. max_composed_dependencies cap rejects excess dependencies.
  let cap_limits = WasmResourceLimits { max_composed_dependencies: 1, ..WasmResourceLimits::default() };
  let cap_loader = permissive_loader(cap_limits).with_dependencies([WasmComponentDependency::new("leaf", leaf_wasm.clone()), WasmComponentDependency::new("mid", mid_wasm.clone())]);
  let cap_err = cap_loader.compile(WasmSource::bytes("cap-root", root_wasm.clone()), CompileOptions::default()).await.err().expect("exceeding max_composed_dependencies must fail");
  assert!(cap_err.to_string().contains("composed dependency count 2 exceeds maximum allowed (1)"), "unexpected cap error: {cap_err}");

  // 4. Dependencies exporting reserved host interface prefixes (`wasi:` or `cordis:`) are rejected.
  for reserved_iface in ["wasi:test/spoof@0.1.0", "cordis:test/spoof@0.1.0"] {
    let spoof_dep = wat::parse_str(format!(
      r#"(component
        (core module $m (func (export "f") (result i32) (i32.const 1)))
        (core instance $i (instantiate $m))
        (func $f (result u32) (canon lift (core func $i "f")))
        (instance $e (export "f" (func $f)))
        (export "{reserved_iface}" (instance $e))
      )"#
    ))
    .expect("parse spoof dep");
    let spoof_loader = permissive_loader(WasmResourceLimits::default()).with_dependency(WasmComponentDependency::new("spoof", spoof_dep));
    let spoof_err = spoof_loader.compile(WasmSource::bytes("spoof-root", root_wasm.clone()), CompileOptions::default()).await.err().expect("reserved host interface export must be rejected");
    assert!(spoof_err.to_string().contains("reserved host interface"), "unexpected reserved prefix error for {reserved_iface}: {spoof_err}");
  }

  // 5. Iterative topological sort handles transitive chains and prunes unreferenced dependencies cleanly.
  let topo_loader = permissive_loader(WasmResourceLimits::default()).with_dependencies([
    WasmComponentDependency::new("unused", unused_dep_wasm),
    WasmComponentDependency::new("mid", mid_wasm),
    WasmComponentDependency::new("leaf", leaf_wasm),
  ]);
  let topo_compiled = compile_bytes(&topo_loader, "topo-root", root_wasm, CompileOptions::default()).await.expect("compile topo chain with unreferenced dep");
  let ctx = Context::new();
  let (fiber, handle, _) = mount_compiled(&ctx, &topo_loader, topo_compiled, Inject::default(), None, WasmPluginConfig::default(), None).await;
  assert_eq!(handle.call_service("math", "step", Vec::new()).await.expect("topo call"), 15u32.to_le_bytes().to_vec());
  fiber.dispose().await.expect("dispose topo");

  // 6. WasmPluginManifest::dependencies validation, has_policy_overrides(), and canonical digest coverage.
  let base_manifest = WasmPluginManifest::new("composed-plugin");
  assert!(!base_manifest.has_policy_overrides());
  let with_dep_manifest = base_manifest.clone().with_dependency(WasmManifestDependency::new("leaf", "deps/leaf.wasm").with_expected_blake3("a".repeat(64)));
  assert!(with_dep_manifest.has_policy_overrides());
  with_dep_manifest.validate().expect("valid manifest dependency");
  assert_ne!(manifest_canonical_digest(&base_manifest), manifest_canonical_digest(&with_dep_manifest));

  let bad_name = WasmPluginManifest::new("bad").with_dependency(WasmManifestDependency::new("   ", "deps/leaf.wasm"));
  let err_name = bad_name.validate().unwrap_err().to_string();
  assert!(err_name.to_ascii_lowercase().contains("name"), "expected name error, got: {err_name}");
  let bad_path = WasmPluginManifest::new("bad").with_dependency(WasmManifestDependency::new("leaf", ""));
  let err_path = bad_path.validate().unwrap_err().to_string();
  assert!(err_path.to_ascii_lowercase().contains("path"), "expected path error, got: {err_path}");
  let bad_hash = WasmPluginManifest::new("bad").with_dependency(WasmManifestDependency::new("leaf", "deps/leaf.wasm").with_expected_blake3("not-a-blake3-hash"));
  let err_hash = bad_hash.validate().unwrap_err().to_string();
  assert!(err_hash.to_ascii_lowercase().contains("blake3") || err_hash.to_ascii_lowercase().contains("hash") || err_hash.to_ascii_lowercase().contains("hex"), "expected hash error, got: {err_hash}");
}

#[cfg(feature = "wasi-cloud")]
#[tokio::test]
async fn wasi_cloud_config_and_kv_enforce_host_heap_budget() {
  use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, OK_UNIT_WAT, mem_mod_wat};
  use cordis_package_wasm::{KvStore, VariablesStore};

  // 1. wasi:config/store.get enforces host_heap_budget on returned value.
  let cfg_wat = format!(
    r#"(component
      (import "wasi:config/store@0.2.0-rc.1" (instance $cfg
        (type $err-def (variant (case "upstream" string) (case "io" string)))
        (export "error" (type $err (eq $err-def)))
        (export "get" (func (param "key" string) (result (result (option string) (error $err)))))
      ))
      {mem}
      (alias export $cfg "get" (func $cfg_get))
      (core func $c_get (canon lower (func $cfg_get) (memory $memory) (realloc $realloc)))
      (core module $guest
        (import "m" "memory" (memory 1))
        (import "m" "realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
        (import "c" "get" (func $get (param i32 i32 i32)))
        (func $ok_unit (result i32) {OK_UNIT_WAT})
        (func (export "apply") (param i32 i32) (result i32) (call $ok_unit))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (call $ok_unit))
        (func (export "dispose"))
        (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
          (call $get (i32.const 2048) (i32.const 3) (i32.const 1024))
          ;; Return 1-byte result tag (0 = ok, 1 = err)
          (i32.store8 (i32.const 2100) (i32.load8_u (i32.const 1024)))
          (i32.store8 (i32.const 512) (i32.const 0))
          (i32.store (i32.const 516) (i32.const 2100))
          (i32.store (i32.const 520) (i32.const 1))
          (i32.const 512))
      )
      (core instance $impl_inst (instantiate $guest
        (with "m" (instance $mem_inst))
        (with "c" (instance (export "get" (func $c_get))))
      ))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#,
    mem = mem_mod_wat(1, 4096, r#"(data (i32.const 2048) "big")"#),
  );
  let cfg_wasm = wat::parse_str(&cfg_wat).expect("parse config budget WAT");
  let vars = VariablesStore::new();
  vars.set("big", "x".repeat(256));

  let tight_limits = WasmResourceLimits { max_wasi_http_host_bytes: 64, ..WasmResourceLimits::default() };
  let tight_loader = permissive_loader(tight_limits).with_variables_store(vars.clone()).with_allowed_variables(["big"]);
  let ctx = Context::new();
  let comp = compile_bytes(&tight_loader, "cfg-tight", cfg_wasm.clone(), CompileOptions::default()).await.unwrap();
  let (f1, h1, _) = mount_compiled(&ctx, &tight_loader, comp, Inject::default(), None, WasmPluginConfig::default(), None).await;
  let res_tight = h1.call_service("cfg", "get", Vec::new()).await.unwrap();
  assert_eq!(res_tight, vec![1], "config.get exceeding host_heap_budget must return Err(Upstream)");
  f1.dispose().await.unwrap();

  let ok_limits = WasmResourceLimits { max_wasi_http_host_bytes: 512, ..WasmResourceLimits::default() };
  let ok_loader = permissive_loader(ok_limits).with_variables_store(vars).with_allowed_variables(["big"]);
  let comp_ok = compile_bytes(&ok_loader, "cfg-ok", cfg_wasm, CompileOptions::default()).await.unwrap();
  let (f2, h2, _) = mount_compiled(&ctx, &ok_loader, comp_ok, Inject::default(), None, WasmPluginConfig::default(), None).await;
  let res_ok = h2.call_service("cfg", "get", Vec::new()).await.unwrap();
  assert_eq!(res_ok, vec![0], "config.get within host_heap_budget must succeed");
  f2.dispose().await.unwrap();

  // 2. wasi:keyvalue/store.bucket.set enforces host_heap_budget before copying value bytes.
  let kv_wat = format!(
    r#"(component
      (import "wasi:keyvalue/store@0.2.0-draft" (instance $kv
        (type $err-def (variant (case "no-such-store") (case "access-denied") (case "other" string)))
        (export "error" (type $err (eq $err-def)))
        (export "bucket" (type $bucket (sub resource)))
        (export "open" (func (param "identifier" string) (result (result (own $bucket) (error $err)))))
        (export "[method]bucket.set" (func (param "self" (borrow $bucket)) (param "key" string) (param "value" (list u8)) (result (result (error $err)))))
      ))
      {mem}
      (alias export $kv "open" (func $kv_open))
      (alias export $kv "[method]bucket.set" (func $kv_set))
      (core func $c_open (canon lower (func $kv_open) (memory $memory) (realloc $realloc)))
      (core func $c_set (canon lower (func $kv_set) (memory $memory) (realloc $realloc)))
      (core module $guest
        (import "m" "memory" (memory 1))
        (import "m" "realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
        (import "k" "open" (func $open (param i32 i32 i32)))
        (import "k" "set" (func $set (param i32 i32 i32 i32 i32 i32)))
        (func $ok_unit (result i32) {OK_UNIT_WAT})
        (func (export "apply") (param i32 i32) (result i32) (call $ok_unit))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (call $ok_unit))
        (func (export "dispose"))
        (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
          (local $b i32)
          (call $open (i32.const 2048) (i32.const 3) (i32.const 1024))
          (local.set $b (i32.load (i32.const 1028)))
          (call $set (local.get $b) (i32.const 2052) (i32.const 1) (i32.const 2064) (i32.const 128) (i32.const 1024))
          (i32.store8 (i32.const 2200) (i32.load8_u (i32.const 1024)))
          (i32.store8 (i32.const 512) (i32.const 0))
          (i32.store (i32.const 516) (i32.const 2200))
          (i32.store (i32.const 520) (i32.const 1))
          (i32.const 512))
      )
      (core instance $impl_inst (instantiate $guest
        (with "m" (instance $mem_inst))
        (with "k" (instance (export "open" (func $c_open)) (export "set" (func $c_set))))
      ))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#,
    mem = mem_mod_wat(1, 4096, r#"(data (i32.const 2048) "app") (data (i32.const 2052) "k")"#),
  );
  let kv_wasm = wat::parse_str(&kv_wat).expect("parse kv budget WAT");
  let kv = KvStore::new();
  let kv_tight = permissive_loader(WasmResourceLimits { max_wasi_http_host_bytes: 64, ..WasmResourceLimits::default() }).with_kv_store(kv.clone()).with_allowed_kv_stores(["app"]);
  let kv_comp = compile_bytes(&kv_tight, "kv-tight", kv_wasm, CompileOptions::default()).await.unwrap();
  let (f3, h3, _) = mount_compiled(&ctx, &kv_tight, kv_comp, Inject::default(), None, WasmPluginConfig::default(), None).await;
  let kv_res = h3.call_service("kv", "set", Vec::new()).await.unwrap();
  assert_eq!(kv_res, vec![1], "bucket.set exceeding host_heap_budget must return Err(Other)");
  assert!(!kv.exists("app", "k"), "rejected bucket.set must not mutate KvStore");
  f3.dispose().await.unwrap();
}

#[cfg(any(feature = "wasi-http", feature = "bridge-http"))]
#[test]
fn outbound_client_tls_policy_resolution_builders_and_loader_wiring() {
  use cordis_package_wasm::{HttpTlsConfig, WasmOutboundTlsConfig, WasmOutboundTlsPolicy, WasmPluginLoader};

  let default_tls = HttpTlsConfig::new().with_custom_ca_der(vec![1, 2, 3]);
  let wildcard_rule =
    WasmOutboundTlsConfig::new(["*.internal.example"]).expect("wildcard tls rule").with_ca_cert_pem(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n").with_use_webpki_roots(false);
  let plugin_rule = WasmOutboundTlsConfig::new(["api.internal.example"])
    .expect("plugin tls rule")
    .with_plugins(["payments"])
    .with_ca_cert_der(vec![4, 5, 6])
    .with_client_identity_pem(b"cert-pem".to_vec(), b"key-pem".to_vec());

  let policy = WasmOutboundTlsPolicy::new().with_default_tls(default_tls.clone()).with_rule(plugin_rule.clone()).with_rule(wildcard_rule.clone());

  let http_url = url::Url::parse("http://api.internal.example/v1").unwrap();
  let internal_url = url::Url::parse("https://api.internal.example/v1").unwrap();
  let external_url = url::Url::parse("https://external.example/v1").unwrap();

  // Non-HTTPS URLs never receive TLS config.
  assert!(policy.resolve_tls(Some("payments"), &http_url).is_none());

  // Plugin-scoped rule takes precedence for matching plugin + host.
  let resolved_payments = policy.resolve_tls(Some("payments"), &internal_url).expect("payments rule");
  assert_eq!(resolved_payments.digest(), plugin_rule.tls.digest());

  // Other plugins fall through to the wildcard rule.
  let resolved_other = policy.resolve_tls(Some("catalog"), &internal_url).expect("wildcard rule");
  assert_eq!(resolved_other.digest(), wildcard_rule.tls.digest());

  // Unmatched HTTPS hosts fall back to default_tls.
  let resolved_default = policy.resolve_tls(Some("catalog"), &external_url).expect("default tls");
  assert_eq!(resolved_default.digest(), default_tls.digest());

  // Loader builder wiring stores the policy.
  let loader = WasmPluginLoader::with_defaults().expect("loader").with_outbound_tls_policy(policy);
  assert!(!loader.outbound_tls_policy().is_empty());
}

fn build_leaf_and_root_pair(leaf_val: u32) -> (Vec<u8>, Vec<u8>) {
  use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, OK_UNIT_WAT, mem_mod_wat};
  let leaf = wat::parse_str(format!(
    r#"(component
      (core module $m (func (export "base") (result i32) (i32.const {leaf_val})))
      (core instance $i (instantiate $m))
      (func $base (result u32) (canon lift (core func $i "base")))
      (instance $exp (export "base" (func $base)))
      (export "acme:test/leaf@0.1.0" (instance $exp))
    )"#
  ))
  .expect("parse leaf");
  let mem = mem_mod_wat(1, 4096, "");
  let root = wat::parse_str(format!(
    r#"(component
      (import "acme:test/leaf@0.1.0" (instance $leaf (export "base" (func (result u32)))))
      {mem}
      (alias export $leaf "base" (func $base_f))
      (core func $c_base (canon lower (func $base_f)))
      (core module $guest
        (import "m" "memory" (memory 1))
        (import "m" "realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
        (import "leaf" "base" (func $base (result i32)))
        (func $ok_unit (result i32) {OK_UNIT_WAT})
        (func (export "apply") (param i32 i32) (result i32) (call $ok_unit))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (call $ok_unit))
        (func (export "dispose"))
        (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
          (local $v i32)
          (local.set $v (call $base))
          (i32.store (i32.const 2048) (local.get $v))
          (i32.store8 (i32.const 512) (i32.const 0))
          (i32.store (i32.const 516) (i32.const 2048))
          (i32.store (i32.const 520) (i32.const 4))
          (i32.const 512))
      )
      (core instance $impl_inst (instantiate $guest
        (with "m" (instance $mem_inst))
        (with "leaf" (instance (export "base" (func $c_base))))
      ))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  ))
  .expect("parse root");
  (leaf, root)
}

#[tokio::test]
async fn dependency_manifest_digest_verification_enforces_manifest_binding() {
  use cordis_integrity::{MlDsa65Keypair, TrustStore, blake3_hash};
  use cordis_package_wasm::{WasmComponentDependency, WasmHostError, WasmPluginLoader, WasmSource, WasmTrustPolicy, manifest_canonical_digest, sign_wasm_artifact};

  let (leaf_wasm, root_wasm) = build_leaf_and_root_pair(42);
  let kp = MlDsa65Keypair::generate().expect("keypair");
  let trust = TrustStore::new().with_key(kp.public_key().clone());
  let dep_manifest = WasmPluginManifest::new("signed-leaf").with_allowed_events(["leaf.evt"]);
  let dep_md = manifest_canonical_digest(&dep_manifest);
  let dep_env = sign_wasm_artifact(kp.secret_key(), &leaf_wasm, Some("signed-leaf".into()), Some(&dep_manifest)).expect("sign dep");
  let root_env = sign_wasm_artifact(kp.secret_key(), &root_wasm, Some("strict-root".into()), None).expect("sign root");

  let make_loader = |dep: WasmComponentDependency| WasmPluginLoader::with_defaults().expect("loader").with_trust_store(trust.clone()).with_trust_policy(WasmTrustPolicy::Strict).with_dependency(dep);

  // 1. Valid manifest_digest passes verification and compiles.
  let ok_loader = make_loader(WasmComponentDependency::new("signed-leaf", leaf_wasm.clone()).with_envelope(dep_env.clone()).with_manifest_digest(dep_md));
  let compiled = ok_loader
    .compile(WasmSource::bytes("strict-root", root_wasm.clone()), CompileOptions::new().with_envelope(root_env.clone()))
    .await
    .expect("manifest-bound dependency with matching digest must compile")
    .expect("compiled plugin");
  assert_eq!(compiled.name(), "strict-root");

  // 2. Missing manifest_digest fails closed with IntegrityMismatch.
  let missing_loader = make_loader(WasmComponentDependency::new("signed-leaf", leaf_wasm.clone()).with_envelope(dep_env.clone()));
  let missing_err =
    missing_loader.compile(WasmSource::bytes("strict-root", root_wasm.clone()), CompileOptions::new().with_envelope(root_env.clone())).await.err().expect("missing manifest_digest must fail");
  assert!(matches!(missing_err, WasmHostError::IntegrityMismatch { .. }), "expected IntegrityMismatch, got: {missing_err:?}");

  // 3. Tampered manifest_digest fails closed with IntegrityMismatch.
  let tampered_loader = make_loader(WasmComponentDependency::new("signed-leaf", leaf_wasm).with_envelope(dep_env).with_manifest_digest(blake3_hash(b"tampered-manifest")));
  let tampered_err = tampered_loader.compile(WasmSource::bytes("strict-root", root_wasm), CompileOptions::new().with_envelope(root_env)).await.err().expect("tampered manifest_digest must fail");
  assert!(matches!(tampered_err, WasmHostError::IntegrityMismatch { .. }), "expected IntegrityMismatch, got: {tampered_err:?}");
}

#[tokio::test]
async fn composed_skip_if_digest_tracks_dependencies_and_keeps_root_expected_blake3() {
  use cordis_integrity::blake3_hash;
  use cordis_package_wasm::{WasmComponentDependency, WasmHostError, WasmSource};

  let (leaf_v1, root_wasm) = build_leaf_and_root_pair(42);
  let (leaf_v2, _) = build_leaf_and_root_pair(99);
  let root_digest = blake3_hash(&root_wasm);

  // 1. Initial composed compile returns a composed digest distinct from the raw root digest.
  let loader_v1 = permissive_loader(WasmResourceLimits::default()).with_dependency(WasmComponentDependency::new("leaf", leaf_v1.clone()));
  let c1 = loader_v1.compile(WasmSource::bytes("root", root_wasm.clone()), CompileOptions::default()).await.expect("compile v1").expect("compiled v1");
  assert_ne!(c1.digest(), root_digest, "composed digest must incorporate dependencies");

  // 2. Unchanged root + unchanged dependency skips recompilation via skip_if_digest.
  let skipped = loader_v1.compile(WasmSource::bytes("root", root_wasm.clone()), CompileOptions::new().with_skip_if_digest(Some(c1.digest()))).await.expect("skip check");
  assert!(skipped.is_none(), "unchanged composed plugin must be skipped");

  // 3. Passing raw root digest as skip_if_digest does NOT skip a composed plugin.
  let not_skipped_raw =
    loader_v1.compile(WasmSource::bytes("root", root_wasm.clone()), CompileOptions::new().with_skip_if_digest(Some(root_digest))).await.expect("raw root digest must not skip composed plugin");
  assert!(not_skipped_raw.is_some());

  // 4. Modifying a dependency with identical root bytes triggers recompilation and runs new dep code.
  let loader_v2 = permissive_loader(WasmResourceLimits::default()).with_dependency(WasmComponentDependency::new("leaf", leaf_v2));
  let c2 = loader_v2
    .compile(WasmSource::bytes("root", root_wasm.clone()), CompileOptions::new().with_skip_if_digest(Some(c1.digest())))
    .await
    .expect("compile v2")
    .expect("modified dependency must recompile instead of skipping");
  assert_ne!(c2.digest(), c1.digest());
  let ctx = Context::new();
  let (fiber, handle, _) = mount_compiled(&ctx, &loader_v2, c2, Inject::default(), None, WasmPluginConfig::default(), None).await;
  assert_eq!(handle.call_service("math", "compute", Vec::new()).await.unwrap(), 99u32.to_le_bytes().to_vec());
  fiber.dispose().await.unwrap();

  // 5. Root manifest expected_blake3 checks validate against raw root digest in both compile and into_component.
  let good_manifest = WasmPluginManifest::new("root").with_expected_blake3(root_digest.to_hex());
  let c_with_manifest = loader_v1
    .compile(WasmSource::bytes("root", root_wasm.clone()), CompileOptions::new().with_manifest(good_manifest.clone()))
    .await
    .expect("compile with raw root expected_blake3 must succeed")
    .expect("compiled with manifest");
  loader_v1.into_component(c_with_manifest, ComponentOptions::new().with_manifest(good_manifest)).expect("into_component with raw root expected_blake3 must succeed");

  let wrong_manifest = WasmPluginManifest::new("root").with_expected_blake3(c1.digest().to_hex());
  let err = loader_v1.into_component(c1, ComponentOptions::new().with_manifest(wrong_manifest)).err().expect("composed digest must not match root expected_blake3");
  assert!(matches!(err, WasmHostError::DigestMismatch { .. }), "expected DigestMismatch, got: {err:?}");
}

#[tokio::test]
async fn composed_dependency_enforces_pinned_manifest_digest_under_strict_policy() {
  use cordis_integrity::{MlDsa65Keypair, TrustStore, blake3_hash};
  use cordis_package_wasm::{WasmComponentDependency, WasmPluginLoader, WasmSource, WasmTrustPolicy, sign_wasm_artifact};

  let kp = MlDsa65Keypair::generate().expect("keypair");
  let trust = TrustStore::new().with_key(kp.public_key().clone());
  let (leaf_wasm, root_wasm) = build_leaf_and_root_pair(7);

  // Sign root and leaf WITHOUT a manifest_digest in leaf's envelope.
  let root_env = sign_wasm_artifact(kp.secret_key(), &root_wasm, Some("root".into()), None).expect("sign root");
  let leaf_env = sign_wasm_artifact(kp.secret_key(), &leaf_wasm, Some("leaf".into()), None).expect("sign leaf");
  let pinned_digest = blake3_hash(b"expected-leaf-manifest");

  let dep = WasmComponentDependency::new("leaf", leaf_wasm).with_envelope(leaf_env).with_manifest_digest(pinned_digest);
  let loader = WasmPluginLoader::with_defaults().expect("loader").with_trust_store(trust).with_trust_policy(WasmTrustPolicy::Strict).with_dependency(dep);

  let err = loader
    .compile(WasmSource::bytes("root", root_wasm), CompileOptions::new().with_envelope(root_env))
    .await
    .err()
    .expect("caller-pinned dep.manifest_digest must fail closed when envelope omits manifest_digest");
  assert!(err.to_string().contains("manifest"), "expected manifest digest verification failure, got: {err:?}");
}

#[tokio::test]
async fn composed_component_preserves_wit_resources_across_dependency_boundary() {
  use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, OK_UNIT_WAT, mem_mod_wat};
  use cordis_package_wasm::{WasmComponentDependency, WasmSource};

  // Dependency component exports `acme:state/counter@0.1.0` with a stateful WIT resource `counter`:
  // constructor(init: u32), method `inc(delta: u32) -> u32`.
  let dep_wasm = wat::parse_str(
    r#"(component
      (component $iface
        (core module $impl
          (memory (export "memory") 1)
          (global $next (mut i32) (i32.const 1))
          (func (export "[constructor]counter") (param $init i32) (result i32)
            (local $id i32)
            (local.set $id (global.get $next))
            (global.set $next (i32.add (local.get $id) (i32.const 1)))
            (i32.store (i32.mul (local.get $id) (i32.const 4)) (local.get $init))
            (local.get $id)
          )
          (func (export "[method]counter.inc") (param $rep i32) (param $delta i32) (result i32)
            (local $addr i32) (local $val i32)
            (local.set $addr (i32.mul (local.get $rep) (i32.const 4)))
            (local.set $val (i32.add (i32.load (local.get $addr)) (local.get $delta)))
            (i32.store (local.get $addr) (local.get $val))
            (local.get $val)
          )
          (func (export "dtor") (param $rep i32))
        )
        (core instance $i (instantiate $impl))
        (alias core export $i "dtor" (core func $dtor))
        (type $counter (resource (rep i32) (dtor (core func $dtor))))
        (core func $new (canon resource.new $counter))
        (core func $rep (canon resource.rep $counter))
        (core module $shim
          (import "i" "[constructor]counter" (func $c (param i32) (result i32)))
          (import "i" "[method]counter.inc" (func $inc (param i32 i32) (result i32)))
          (import "r" "new" (func $new (param i32) (result i32)))
          (import "r" "rep" (func $rep (param i32) (result i32)))
          (func (export "ctor") (param i32) (result i32) (call $new (call $c (local.get 0))))
          (func (export "inc") (param i32 i32) (result i32) (call $inc (local.get 0) (local.get 1)))
        )
        (core instance $s (instantiate $shim
          (with "i" (instance $i))
          (with "r" (instance (export "new" (func $new)) (export "rep" (func $rep))))
        ))
        (export $c_exp "counter" (type $counter))
        (func $f_ctor (param "init" u32) (result (own $c_exp)) (canon lift (core func $s "ctor")))
        (func $f_inc (param "self" (borrow $c_exp)) (param "delta" u32) (result u32) (canon lift (core func $s "inc")))
        (export "[constructor]counter" (func $f_ctor))
        (export "[method]counter.inc" (func $f_inc))
      )
      (instance $exp (instantiate $iface))
      (export "acme:state/counter@0.1.0" (instance $exp))
    )"#,
  )
  .expect("parse resource dep component");

  let mem = mem_mod_wat(1, 1024, "");
  let root_wat = format!(
    r#"(component
      (import "acme:state/counter@0.1.0" (instance $ctr
        (export "counter" (type $counter (sub resource)))
        (export "[constructor]counter" (func (param "init" u32) (result (own $counter))))
        (export "[method]counter.inc" (func (param "self" (borrow $counter)) (param "delta" u32) (result u32)))
      ))
      (alias export $ctr "counter" (type $ctr_ty))
      (alias export $ctr "[constructor]counter" (func $ctor))
      (alias export $ctr "[method]counter.inc" (func $inc))
      {mem}
      (core func $c_ctor (canon lower (func $ctor)))
      (core func $c_inc (canon lower (func $inc)))
      (core func $c_drop (canon resource.drop $ctr_ty))
      (core module $guest
        (import "m" "memory" (memory 1))
        (import "c" "ctor" (func $ctor (param i32) (result i32)))
        (import "c" "inc" (func $inc (param i32 i32) (result i32)))
        (import "c" "drop" (func $drop (param i32)))
        (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "dispose"))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
          (local $h i32) (local $v i32)
          (local.set $h (call $ctor (i32.const 10)))
          (local.set $v (call $inc (local.get $h) (i32.const 5)))
          (local.set $v (call $inc (local.get $h) (i32.const 27)))
          (call $drop (local.get $h))
          (i32.store (i32.const 256) (local.get $v))
          (i32.store8 (i32.const 512) (i32.const 0))
          (i32.store (i32.const 516) (i32.const 256))
          (i32.store (i32.const 520) (i32.const 4))
          (i32.const 512)
        )
      )
      (core instance $impl_inst (instantiate $guest
        (with "m" (instance $mem_inst))
        (with "c" (instance (export "ctor" (func $c_ctor)) (export "inc" (func $c_inc)) (export "drop" (func $c_drop))))
      ))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let root_wasm = wat::parse_str(&root_wat).expect("parse resource root component");

  let loader = permissive_loader(WasmResourceLimits::default()).with_dependency(WasmComponentDependency::new("state-dep", dep_wasm));
  let compiled = loader.compile(WasmSource::bytes("resource-root", root_wasm), CompileOptions::default()).await.expect("compile composed resource component").expect("compiled");
  let ctx = Context::new();
  let (fiber, handle, _) = mount_compiled(&ctx, &loader, compiled, Inject::default(), None, WasmPluginConfig::default(), None).await;
  let out = handle.call_service("state", "run", Vec::new()).await.expect("resource call succeeds");
  assert_eq!(out, 42u32.to_le_bytes().to_vec(), "10 + 5 + 27 must equal 42 across composed resource boundary");
  fiber.dispose().await.unwrap();
}

#[cfg(feature = "wasi-cloud")]
#[tokio::test]
async fn composed_call_rejection_drops_owned_resources_without_leak() {
  use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, OK_UNIT_WAT, mem_mod_wat};
  use cordis_package_wasm::{SecretValue, SecretsBackend, SecretsError, SecretsFuture, SecretsStore, WasmCapabilitySet, WasmComponentDependency, WasmRpcCallerContext, WasmSource};
  use std::sync::atomic::{AtomicUsize, Ordering};

  struct DtorCounter(AtomicUsize);
  impl SecretsBackend for DtorCounter {
    fn get<'a>(&'a self, _caller: &'a WasmRpcCallerContext, key: &'a str, _field: Option<&'a str>) -> SecretsFuture<'a, SecretValue> {
      if key == "dtor" {
        self.0.fetch_add(1, Ordering::AcqRel);
      }
      Box::pin(async { Err(SecretsError::NotFound) })
    }
  }

  // Dependency exports a resource `counter` whose destructor calls `wasmcloud:secrets/store.get("dtor")`
  // so host observes destructor execution even when the caller traps on composed-call rejection.
  let dep_wasm = wat::parse_str(
    r#"(component
      (import "wasmcloud:secrets/store@0.1.0-draft" (instance $sec-store
        (type $se-def (variant (case "upstream" string) (case "io" string) (case "not-found")))
        (export "secrets-error" (type $se (eq $se-def)))
        (export "secret" (type $secret (sub resource)))
        (export "get" (func (param "key" string) (result (result (own $secret) (error $se)))))
      ))
      (component $iface
        (import "sec" (instance $sec
          (type $se-def (variant (case "upstream" string) (case "io" string) (case "not-found")))
          (export "secrets-error" (type $se (eq $se-def)))
          (export "secret" (type $secret (sub resource)))
          (export "get" (func (param "key" string) (result (result (own $secret) (error $se)))))
        ))
        (alias export $sec "get" (func $sec-get))
        (core module $impl
          (memory (export "memory") 4)
          (data (i32.const 512) "dtor")
          (global $next (mut i32) (i32.const 1))
          (global $bump (mut i32) (i32.const 4096))
          (func (export "realloc") (param i32 i32 i32 i32) (result i32)
            (local $p i32)
            (local.set $p (global.get $bump))
            (global.set $bump (i32.and (i32.add (i32.add (local.get $p) (local.get 3)) (i32.const 7)) (i32.const -8)))
            (local.get $p)
          )
          (func (export "ctor") (param $init i32) (result i32)
            (local $id i32)
            (local.set $id (global.get $next))
            (global.set $next (i32.add (local.get $id) (i32.const 1)))
            (local.get $id)
          )
          (func (export "consume") (param $rep i32) (param $ptr i32) (param $len i32) (result i32)
            (local.get $len)
          )
          (func (export "make-ret") (param $h i32) (param $len i32) (result i32)
            (i32.store (i32.const 256) (local.get $h))
            (i32.store (i32.const 260) (i32.const 1024))
            (i32.store (i32.const 264) (local.get $len))
            (i32.const 256)
          )
        )
        (core instance $i (instantiate $impl))
        (alias core export $i "memory" (core memory $mem))
        (alias core export $i "realloc" (core func $realloc))
        (core func $c-get (canon lower (func $sec-get) (memory $mem) (realloc $realloc)))
        (core module $dtor_mod
          (import "s" "get" (func $get (param i32 i32 i32)))
          (func (export "dtor") (param $rep i32)
            (call $get (i32.const 512) (i32.const 4) (i32.const 768))
          )
        )
        (core instance $dm (instantiate $dtor_mod (with "s" (instance (export "get" (func $c-get))))))
        (alias core export $dm "dtor" (core func $dtor))
        (type $counter (resource (rep i32) (dtor (core func $dtor))))
        (core func $new (canon resource.new $counter))
        (core func $drop (canon resource.drop $counter))
        (core module $shim
          (import "i" "ctor" (func $c (param i32) (result i32)))
          (import "i" "consume" (func $consume (param i32 i32 i32) (result i32)))
          (import "i" "make-ret" (func $make_ret (param i32 i32) (result i32)))
          (import "r" "new" (func $new (param i32) (result i32)))
          (import "r" "drop" (func $drop (param i32)))
          (func (export "ctor") (param i32) (result i32) (call $new (call $c (local.get 0))))
          (func (export "consume") (param i32 i32 i32) (result i32)
            (local $r i32)
            (local.set $r (call $consume (local.get 0) (local.get 1) (local.get 2)))
            (call $drop (local.get 0))
            (local.get $r)
          )
          (func (export "make") (param i32 i32) (result i32)
            (call $make_ret (call $new (call $c (local.get 0))) (local.get 1))
          )
        )
        (core instance $s (instantiate $shim
          (with "i" (instance $i))
          (with "r" (instance (export "new" (func $new)) (export "drop" (func $drop))))
        ))
        (export $c_exp "counter" (type $counter))
        (func $f_ctor (param "init" u32) (result (own $c_exp)) (canon lift (core func $s "ctor")))
        (func $f_consume (param "c" (own $c_exp)) (param "payload" string) (result u32) (canon lift (core func $s "consume") (memory $mem) (realloc $realloc)))
        (func $f_make (param "init" u32) (param "len" u32) (result (tuple (own $c_exp) string)) (canon lift (core func $s "make") (memory $mem) (realloc $realloc)))
        (export "[constructor]counter" (func $f_ctor))
        (export "consume-with-payload" (func $f_consume))
        (export "make-with-payload" (func $f_make))
      )
      (instance $exp (instantiate $iface (with "sec" (instance $sec-store))))
      (export "acme:leak/counter@0.1.0" (instance $exp))
    )"#,
  )
  .expect("parse leak dep component");

  let mem = mem_mod_wat(4, 16384, "");
  let root_wat = format!(
    r#"(component
      (import "acme:leak/counter@0.1.0" (instance $ctr
        (export "counter" (type $counter (sub resource)))
        (export "[constructor]counter" (func (param "init" u32) (result (own $counter))))
        (export "consume-with-payload" (func (param "c" (own $counter)) (param "payload" string) (result u32)))
        (export "make-with-payload" (func (param "init" u32) (param "len" u32) (result (tuple (own $counter) string))))
      ))
      (alias export $ctr "counter" (type $ctr_ty))
      (alias export $ctr "[constructor]counter" (func $ctor))
      (alias export $ctr "consume-with-payload" (func $consume))
      (alias export $ctr "make-with-payload" (func $make))
      {mem}
      (core func $c_ctor (canon lower (func $ctor)))
      (core func $c_consume (canon lower (func $consume) (memory $memory) (realloc $realloc)))
      (core func $c_make (canon lower (func $make) (memory $memory) (realloc $realloc)))
      (core module $guest
        (import "m" "memory" (memory 4))
        (import "c" "ctor" (func $ctor (param i32) (result i32)))
        (import "c" "consume" (func $consume (param i32 i32 i32) (result i32)))
        (import "c" "make" (func $make (param i32 i32 i32)))
        (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "dispose"))
        ;; method len 1 = "p" (param reject), len 2 = "rr" (result reject)
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
          (local $h i32) (local $v i32)
          (if (i32.eq (local.get 3) (i32.const 1))
            (then
              (local.set $h (call $ctor (i32.const 7)))
              ;; Pass 2048-byte string which exceeds max_payload_bytes = 512.
              (local.set $v (call $consume (local.get $h) (i32.const 2048) (i32.const 2048)))
            )
            (else
              ;; Ask dep to return (own<counter>, 2048-byte string) which exceeds max_payload_bytes = 512.
              (call $make (i32.const 9) (i32.const 2048) (i32.const 1024))
              (local.set $v (i32.const 0))
            )
          )
          (i32.store (i32.const 256) (local.get $v))
          (i32.store8 (i32.const 512) (i32.const 0))
          (i32.store (i32.const 516) (i32.const 256))
          (i32.store (i32.const 520) (i32.const 4))
          (i32.const 512)
        )
      )
      (core instance $impl_inst (instantiate $guest
        (with "m" (instance $mem_inst))
        (with "c" (instance
          (export "ctor" (func $c_ctor))
          (export "consume" (func $c_consume))
          (export "make" (func $c_make))
        ))
      ))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let root_wasm = wat::parse_str(&root_wat).expect("parse leak root component");

  let counter = Arc::new(DtorCounter(AtomicUsize::new(0)));
  let secrets = SecretsStore::from_backend(Arc::clone(&counter) as Arc<dyn SecretsBackend>);
  let limits = WasmResourceLimits { max_payload_bytes: 512, ..WasmResourceLimits::default() };
  let dep = WasmComponentDependency::new("leak-dep", dep_wasm).with_capabilities(WasmCapabilitySet::deny_all().with_allowed_secrets(["dtor"]));
  let loader = permissive_loader(limits).with_secrets_store(secrets).with_allowed_secrets(["dtor"]).with_dependency(dep);
  let compiled = loader.compile(WasmSource::bytes("leak-root", root_wasm), CompileOptions::default()).await.expect("compile").expect("compiled");
  let ctx = Context::new();
  let (fiber, handle, _) = mount_compiled(&ctx, &loader, compiled, Inject::default(), None, WasmPluginConfig::default(), None).await;

  // 1. Param-side rejection must drop the owned counter handle passed into the rejected call.
  let err1 = handle.call_service("s", "p", Vec::new()).await.expect_err("oversized params must be rejected");
  assert!(err1.to_string().contains("payload") || err1.to_string().contains("limit"), "unexpected param err: {err1}");
  assert_eq!(counter.0.load(Ordering::Acquire), 1, "owned param resource destructor must run on param-side rejection");

  // 2. Result-side rejection must drop the owned counter handle returned by the dependency.
  let err2 = handle.call_service("s", "rr", Vec::new()).await.expect_err("oversized results must be rejected");
  assert!(err2.to_string().contains("payload") || err2.to_string().contains("limit"), "unexpected result err: {err2}");
  assert_eq!(counter.0.load(Ordering::Acquire), 2, "owned result resource destructor must run on result-side rejection");

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn composed_transitive_resource_passing_across_three_components() {
  use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, OK_UNIT_WAT, mem_mod_wat};
  use cordis_package_wasm::{WasmComponentDependency, WasmSource};

  // Component C (leaf): defines `counter` resource with constructor, `inc(borrow)`, `dtor`, and `drop-count`.
  let leaf_wasm = wat::parse_str(
    r#"(component
      (component $iface
        (core module $impl
          (memory (export "memory") 1)
          (global $next (mut i32) (i32.const 1))
          (global $drops (mut i32) (i32.const 0))
          (func (export "ctor") (param $init i32) (result i32)
            (local $id i32)
            (local.set $id (global.get $next))
            (global.set $next (i32.add (local.get $id) (i32.const 1)))
            (i32.store (i32.mul (local.get $id) (i32.const 4)) (local.get $init))
            (local.get $id)
          )
          (func (export "inc") (param $rep i32) (param $delta i32) (result i32)
            (local $addr i32) (local $val i32)
            (local.set $addr (i32.mul (local.get $rep) (i32.const 4)))
            (local.set $val (i32.add (i32.load (local.get $addr)) (local.get $delta)))
            (i32.store (local.get $addr) (local.get $val))
            (local.get $val)
          )
          (func (export "dtor") (param $rep i32)
            (global.set $drops (i32.add (global.get $drops) (i32.const 1)))
          )
          (func (export "drop-count") (result i32) (global.get $drops))
        )
        (core instance $i (instantiate $impl))
        (alias core export $i "dtor" (core func $dtor))
        (type $counter (resource (rep i32) (dtor (core func $dtor))))
        (core func $new (canon resource.new $counter))
        (core module $shim
          (import "i" "ctor" (func $c (param i32) (result i32)))
          (import "i" "inc" (func $inc (param i32 i32) (result i32)))
          (import "i" "drop-count" (func $dc (result i32)))
          (import "r" "new" (func $new (param i32) (result i32)))
          (func (export "ctor") (param i32) (result i32) (call $new (call $c (local.get 0))))
          (func (export "inc") (param i32 i32) (result i32) (call $inc (local.get 0) (local.get 1)))
          (func (export "drop-count") (result i32) (call $dc))
        )
        (core instance $s (instantiate $shim
          (with "i" (instance $i))
          (with "r" (instance (export "new" (func $new))))
        ))
        (export $c_exp "counter" (type $counter))
        (func $f_ctor (param "init" u32) (result (own $c_exp)) (canon lift (core func $s "ctor")))
        (func $f_inc (param "self" (borrow $c_exp)) (param "delta" u32) (result u32) (canon lift (core func $s "inc")))
        (func $f_dc (result u32) (canon lift (core func $s "drop-count")))
        (export "[constructor]counter" (func $f_ctor))
        (export "[method]counter.inc" (func $f_inc))
        (export "drop-count" (func $f_dc))
      )
      (instance $exp (instantiate $iface))
      (export "acme:chain/counter@0.1.0" (instance $exp))
    )"#,
  )
  .expect("parse leaf C component");

  // Component B (middle): imports C's counter and relays own/borrow handles between A and C.
  let mid_wasm = wat::parse_str(
    r#"(component
      (import "acme:chain/counter@0.1.0" (instance $ctr
        (export "counter" (type $counter (sub resource)))
        (export "[constructor]counter" (func (param "init" u32) (result (own $counter))))
        (export "[method]counter.inc" (func (param "self" (borrow $counter)) (param "delta" u32) (result u32)))
      ))
      (alias export $ctr "counter" (type $ctr_ty))
      (alias export $ctr "[constructor]counter" (func $c_ctor_f))
      (alias export $ctr "[method]counter.inc" (func $c_inc_f))
      (core func $c_ctor (canon lower (func $c_ctor_f)))
      (core func $c_inc (canon lower (func $c_inc_f)))
      (core func $c_drop (canon resource.drop $ctr_ty))
      (core module $mid_mod
        (import "c" "ctor" (func $ctor (param i32) (result i32)))
        (import "c" "inc" (func $inc (param i32 i32) (result i32)))
        (import "c" "drop" (func $drop (param i32)))
        (func (export "make") (param i32) (result i32) (call $ctor (local.get 0)))
        (func (export "bump") (param i32 i32) (result i32)
          (local $v i32)
          (local.set $v (call $inc (local.get 0) (local.get 1)))
          (call $drop (local.get 0))
          (local.get $v)
        )
        (func (export "finish") (param i32 i32) (result i32)
          (local $v i32)
          (local.set $v (call $inc (local.get 0) (local.get 1)))
          (call $drop (local.get 0))
          (local.get $v)
        )
      )
      (core instance $m (instantiate $mid_mod
        (with "c" (instance (export "ctor" (func $c_ctor)) (export "inc" (func $c_inc)) (export "drop" (func $c_drop))))
      ))
      (func $f_make (param "init" u32) (result (own $ctr_ty)) (canon lift (core func $m "make")))
      (func $f_bump (param "c" (borrow $ctr_ty)) (param "delta" u32) (result u32) (canon lift (core func $m "bump")))
      (func $f_finish (param "c" (own $ctr_ty)) (param "delta" u32) (result u32) (canon lift (core func $m "finish")))
      (instance $relay
        (export "make" (func $f_make))
        (export "bump" (func $f_bump))
        (export "finish" (func $f_finish))
      )
      (export "acme:chain/relay@0.1.0" (instance $relay))
    )"#,
  )
  .expect("parse middle B component");

  // Component A (root): obtains own<counter> via B::make, borrows via B::bump and C::inc,
  // transfers ownership back to B::finish, and checks C::drop-count == 1.
  let mem = mem_mod_wat(1, 1024, "");
  let root_wat = format!(
    r#"(component
      (import "acme:chain/counter@0.1.0" (instance $ctr
        (export "counter" (type $counter (sub resource)))
        (export "[method]counter.inc" (func (param "self" (borrow $counter)) (param "delta" u32) (result u32)))
        (export "drop-count" (func (result u32)))
      ))
      (alias export $ctr "counter" (type $ctr_ty))
      (alias export $ctr "[method]counter.inc" (func $c_inc_f))
      (alias export $ctr "drop-count" (func $c_dc_f))
      (import "acme:chain/relay@0.1.0" (instance $relay
        (export "make" (func (param "init" u32) (result (own $ctr_ty))))
        (export "bump" (func (param "c" (borrow $ctr_ty)) (param "delta" u32) (result u32)))
        (export "finish" (func (param "c" (own $ctr_ty)) (param "delta" u32) (result u32)))
      ))
      (alias export $relay "make" (func $r_make_f))
      (alias export $relay "bump" (func $r_bump_f))
      (alias export $relay "finish" (func $r_finish_f))
      {mem}
      (core func $c_inc (canon lower (func $c_inc_f)))
      (core func $c_dc (canon lower (func $c_dc_f)))
      (core func $r_make (canon lower (func $r_make_f)))
      (core func $r_bump (canon lower (func $r_bump_f)))
      (core func $r_finish (canon lower (func $r_finish_f)))
      (core module $guest
        (import "m" "memory" (memory 1))
        (import "c" "inc" (func $inc (param i32 i32) (result i32)))
        (import "c" "dc" (func $dc (result i32)))
        (import "r" "make" (func $make (param i32) (result i32)))
        (import "r" "bump" (func $bump (param i32 i32) (result i32)))
        (import "r" "finish" (func $finish (param i32 i32) (result i32)))
        (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "dispose"))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
          (local $h i32) (local $v i32) (local $drops i32)
          ;; 10 -> +5 via B::bump (15) -> +7 via C::inc (22) -> +20 via B::finish (42) + drop
          (local.set $h (call $make (i32.const 10)))
          (local.set $v (call $bump (local.get $h) (i32.const 5)))
          (local.set $v (call $inc (local.get $h) (i32.const 7)))
          (local.set $v (call $finish (local.get $h) (i32.const 20)))
          (local.set $drops (call $dc))
          (i32.store (i32.const 256) (local.get $v))
          (i32.store (i32.const 260) (local.get $drops))
          (i32.store8 (i32.const 512) (i32.const 0))
          (i32.store (i32.const 516) (i32.const 256))
          (i32.store (i32.const 520) (i32.const 8))
          (i32.const 512)
        )
      )
      (core instance $impl_inst (instantiate $guest
        (with "m" (instance $mem_inst))
        (with "c" (instance (export "inc" (func $c_inc)) (export "dc" (func $c_dc))))
        (with "r" (instance (export "make" (func $r_make)) (export "bump" (func $r_bump)) (export "finish" (func $r_finish))))
      ))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let root_wasm = wat::parse_str(&root_wat).expect("parse root A component");

  let loader = permissive_loader(WasmResourceLimits::default()).with_dependency(WasmComponentDependency::new("leaf-c", leaf_wasm)).with_dependency(WasmComponentDependency::new("mid-b", mid_wasm));
  let compiled = loader.compile(WasmSource::bytes("root-a", root_wasm), CompileOptions::default()).await.expect("compile 3-tier").expect("compiled");
  let ctx = Context::new();
  let (fiber, handle, _) = mount_compiled(&ctx, &loader, compiled, Inject::default(), None, WasmPluginConfig::default(), None).await;
  let out = handle.call_service("chain", "run", Vec::new()).await.expect("transitive resource call succeeds");
  assert_eq!(out.len(), 8);
  let final_val = u32::from_le_bytes(out[0..4].try_into().unwrap());
  let drops = u32::from_le_bytes(out[4..8].try_into().unwrap());
  assert_eq!(final_val, 42, "10 + 5 (B) + 7 (C) + 20 (B) must equal 42");
  assert_eq!(drops, 1, "transitively transferred counter must be dropped exactly once");
  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn composed_call_depth_limit_fails_closed() {
  use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, OK_UNIT_WAT, mem_mod_wat};
  use cordis_package_wasm::{WasmComponentDependency, WasmSource};

  // Build a 33-level nested option type: option<option<...option<u32>...>> (depth 33 > MAX_VAL_ESTIMATE_DEPTH=32).
  const LEVELS: usize = 33;
  let mut type_defs = String::from("(type $t0 u32)\n");
  for i in 1..=LEVELS {
    type_defs.push_str(&format!("(type $t{i} (option $t{}))\n", i - 1));
  }
  let top_ty = format!("$t{LEVELS}");

  // Lowered ABI for 33 nested options + u32 = 34 i32 params, passed via memory pointer when >16 flat params.
  let dep_wat = format!(
    r#"(component
      (component $iface
        (core module $impl
          (memory (export "memory") 1)
          (func (export "realloc") (param i32 i32 i32 i32) (result i32) (i32.const 1024))
          (func (export "accept") (param i32) (result i32) (i32.const 7))
        )
        (core instance $i (instantiate $impl))
        (alias core export $i "memory" (core memory $mem))
        (alias core export $i "realloc" (core func $realloc))
        {type_defs}
        (func $f_accept (param "v" {top_ty}) (result u32) (canon lift (core func $i "accept") (memory $mem) (realloc $realloc)))
        (export "accept" (func $f_accept))
      )
      (instance $exp (instantiate $iface))
      (export "acme:deep/nest@0.1.0" (instance $exp))
    )"#
  );
  let dep_wasm = wat::parse_str(&dep_wat).expect("parse deep dep");

  // Fill memory at offset 2048 with 33 4-byte-aligned `1` tags (all Some) followed by u32(99).
  let mut init_some = String::new();
  for i in 0..LEVELS {
    init_some.push_str(&format!("(i32.store8 (i32.const {}) (i32.const 1))\n", 2048 + i * 4));
  }
  init_some.push_str(&format!("(i32.store (i32.const {}) (i32.const 99))", 2048 + LEVELS * 4));

  let mem = mem_mod_wat(2, 4096, "");
  let root_wat = format!(
    r#"(component
      (import "acme:deep/nest@0.1.0" (instance $nest
        {type_defs}
        (export "accept" (func (param "v" {top_ty}) (result u32)))
      ))
      (alias export $nest "accept" (func $accept_f))
      {mem}
      (core func $c_accept (canon lower (func $accept_f) (memory $memory) (realloc $realloc)))
      (core module $guest
        (import "m" "memory" (memory 2))
        (import "n" "accept" (func $accept (param i32) (result i32)))
        (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "dispose"))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
          {init_some}
          (i32.store (i32.const 256) (call $accept (i32.const 2048)))
          (i32.store8 (i32.const 512) (i32.const 0))
          (i32.store (i32.const 516) (i32.const 256))
          (i32.store (i32.const 520) (i32.const 4))
          (i32.const 512)
        )
      )
      (core instance $impl_inst (instantiate $guest
        (with "m" (instance $mem_inst))
        (with "n" (instance (export "accept" (func $c_accept))))
      ))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let root_wasm = wat::parse_str(&root_wat).expect("parse deep root");

  let loader = permissive_loader(WasmResourceLimits::default()).with_dependency(WasmComponentDependency::new("deep-dep", dep_wasm));
  let compiled = loader.compile(WasmSource::bytes("deep-root", root_wasm), CompileOptions::default()).await.expect("compile deep").expect("compiled");
  let ctx = Context::new();
  let (fiber, handle, _) = mount_compiled(&ctx, &loader, compiled, Inject::default(), None, WasmPluginConfig::default(), None).await;
  let err = handle.call_service("deep", "run", Vec::new()).await.expect_err("deeply nested composed value must fail closed");
  assert!(err.to_string().contains("nesting depth"), "expected fail-closed nesting depth error, got: {err}");
  fiber.dispose().await.unwrap();
}

#[cfg(feature = "wasi-cloud")]
#[tokio::test]
async fn blobstore_and_sql_hostcalls_enforce_max_call_duration() {
  use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, OK_UNIT_WAT, mem_mod_wat, mount_loaded};
  use cordis_package_wasm::{
    BlobBackend, BlobContainerMetadata, BlobObjectMetadata, BlobReadStream, BlobStore, BlobWriteStream, SqlBackend, SqlExecuteResult, SqlFuture, SqlRowSet, SqlStore, SqlValue,
  };
  use std::sync::{Condvar, Mutex};
  use std::time::Duration;

  // 1. Hanging SQL backend (never completes) -> must fail with SqlError::Timeout under max_call_duration.
  struct HangingSqlBackend;
  impl SqlBackend for HangingSqlBackend {
    fn open<'a>(&'a self, _database: &'a str) -> SqlFuture<'a, String> {
      Box::pin(async {
        std::future::pending::<()>().await;
        unreachable!()
      })
    }
    fn close_connection<'a>(&'a self, _connection_id: &'a str) -> SqlFuture<'a, ()> {
      Box::pin(async { Ok(()) })
    }
    fn query<'a>(&'a self, _connection_id: &'a str, _sql: &'a str, _params: &'a [SqlValue]) -> SqlFuture<'a, SqlRowSet> {
      Box::pin(async {
        std::future::pending::<()>().await;
        unreachable!()
      })
    }
    fn execute<'a>(&'a self, _connection_id: &'a str, _sql: &'a str, _params: &'a [SqlValue]) -> SqlFuture<'a, SqlExecuteResult> {
      Box::pin(async {
        std::future::pending::<()>().await;
        unreachable!()
      })
    }
    fn begin<'a>(&'a self, _connection_id: &'a str) -> SqlFuture<'a, String> {
      Box::pin(async {
        std::future::pending::<()>().await;
        unreachable!()
      })
    }
    fn tx_query<'a>(&'a self, _tx_id: &'a str, _sql: &'a str, _params: &'a [SqlValue]) -> SqlFuture<'a, SqlRowSet> {
      Box::pin(async {
        std::future::pending::<()>().await;
        unreachable!()
      })
    }
    fn tx_execute<'a>(&'a self, _tx_id: &'a str, _sql: &'a str, _params: &'a [SqlValue]) -> SqlFuture<'a, SqlExecuteResult> {
      Box::pin(async {
        std::future::pending::<()>().await;
        unreachable!()
      })
    }
    fn commit<'a>(&'a self, _tx_id: &'a str) -> SqlFuture<'a, ()> {
      Box::pin(async {
        std::future::pending::<()>().await;
        unreachable!()
      })
    }
    fn rollback<'a>(&'a self, _tx_id: &'a str) -> SqlFuture<'a, ()> {
      Box::pin(async { Ok(()) })
    }
  }

  let sql_mem = mem_mod_wat(2, 8192, r#"(data (i32.const 4096) "main")"#);
  let sql_wat = format!(
    r#"(component
      (import "cordis:sql/store@0.1.0" (instance $sql
        (type $err-def (variant
          (case "access-denied" string)
          (case "invalid-query" string)
          (case "timeout")
          (case "connection" string)
          (case "limit-exceeded" string)
          (case "other" string)
        ))
        (export "error" (type $err (eq $err-def)))
        (export "connection" (type $conn (sub resource)))
        (export "open" (func (param "database" string) (result (result (own $conn) (error $err)))))
      ))
      {sql_mem}
      (core func $open-f (canon lower (func $sql "open") (memory $memory) (realloc $realloc)))
      (core module $guest
        (import "m" "memory" (memory 2))
        (import "s" "open" (func $open (param i32 i32 i32)))
        (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "dispose"))
        ;; Returns [result_tag, err_variant_tag] where result_tag=1 (Err) and err_variant_tag=2 (timeout).
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
          (call $open (i32.const 4096) (i32.const 4) (i32.const 1024))
          (i32.store8 (i32.const 256) (i32.load8_u (i32.const 1024)))
          (i32.store8 (i32.const 257) (i32.load8_u (i32.const 1028)))
          (i32.store8 (i32.const 512) (i32.const 0))
          (i32.store (i32.const 516) (i32.const 256))
          (i32.store (i32.const 520) (i32.const 2))
          (i32.const 512)
        )
      )
      (core instance $impl_inst (instantiate $guest
        (with "m" (instance $mem_inst))
        (with "s" (instance (export "open" (func $open-f))))
      ))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let sql_wasm = wat::parse_str(&sql_wat).expect("parse sql timeout component");
  let sql_limits = WasmResourceLimits { max_call_duration: Some(Duration::from_millis(20)), ..WasmResourceLimits::default() };
  let sql_loader = permissive_loader(sql_limits).with_sql_store(SqlStore::new(Arc::new(HangingSqlBackend))).with_allowed_sql_databases(["main"]);
  let sql_ctx = Context::new();
  let (sql_fiber, sql_handle) = mount_loaded(&sql_ctx, &sql_loader, "sql-timeout", sql_wasm).await.expect("mount sql");
  let sql_out = sql_handle.call_service("s", "open", Vec::new()).await;
  match sql_out {
    Ok(bytes) => assert_eq!(bytes, vec![1, 2], "hanging sql::open must fail with Err(SqlError::Timeout) (tag 2)"),
    Err(err) => assert!(err.to_string().to_lowercase().contains("timed out") || err.to_string().to_lowercase().contains("timeout"), "expected timeout error, got: {err}"),
  }
  sql_fiber.dispose().await.unwrap();

  // 2. Blocking BlobBackend gated by a Condvar with RAII Drop guard (always released even on panic -> zero hang, zero wall-clock sleep).
  struct GateGuard(Arc<(Mutex<bool>, Condvar)>);
  impl Drop for GateGuard {
    fn drop(&mut self) {
      let (lock, cv) = &*self.0;
      *lock.lock().unwrap() = true;
      cv.notify_all();
    }
  }
  struct GatedBlobBackend {
    gate: Arc<(Mutex<bool>, Condvar)>,
  }
  impl GatedBlobBackend {
    fn wait_gate(&self) {
      let (lock, cv) = &*self.gate;
      let mut released = lock.lock().unwrap();
      while !*released {
        released = cv.wait(released).unwrap();
      }
    }
  }
  impl BlobBackend for GatedBlobBackend {
    fn create_container(&self, _name: &str) -> Result<(), String> {
      self.wait_gate();
      Ok(())
    }
    fn get_container_info(&self, _name: &str) -> Result<BlobContainerMetadata, String> {
      self.wait_gate();
      Err("released".into())
    }
    fn delete_container(&self, _name: &str) -> Result<(), String> {
      Ok(())
    }
    fn container_exists(&self, _name: &str) -> Result<bool, String> {
      self.wait_gate();
      Ok(false)
    }
    fn list_objects(&self, _container: &str) -> Result<Vec<String>, String> {
      Ok(Vec::new())
    }
    fn has_object(&self, _container: &str, _object: &str) -> Result<bool, String> {
      Ok(false)
    }
    fn object_info(&self, _container: &str, _object: &str) -> Result<BlobObjectMetadata, String> {
      Err("not found".into())
    }
    fn open_read(&self, _container: &str, _object: &str, _start: u64, _end: u64) -> Result<Box<dyn BlobReadStream>, String> {
      Err("not found".into())
    }
    fn begin_write(&self, _container: &str, _object: &str) -> Result<Box<dyn BlobWriteStream>, String> {
      Err("unsupported".into())
    }
    fn delete_object(&self, _container: &str, _object: &str) -> Result<(), String> {
      Ok(())
    }
    fn clear(&self, _container: &str) -> Result<(), String> {
      Ok(())
    }
  }

  let blob_mem = mem_mod_wat(2, 8192, r#"(data (i32.const 4096) "bucket")"#);
  let blob_wat = format!(
    r#"(component
      (import "wasi:blobstore/blobstore@0.2.0-draft" (instance $bs
        (export "container-exists" (func (param "name" string) (result (result bool (error string)))))
      ))
      {blob_mem}
      (core func $exists-f (canon lower (func $bs "container-exists") (memory $memory) (realloc $realloc)))
      (core module $guest
        (import "m" "memory" (memory 2))
        (import "b" "exists" (func $exists (param i32 i32 i32)))
        (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "dispose"))
        ;; Returns [tag, err_bytes..] from container-exists("bucket").
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
          (local $tag i32) (local $ptr i32) (local $len i32)
          (call $exists (i32.const 4096) (i32.const 6) (i32.const 1024))
          (local.set $tag (i32.load8_u (i32.const 1024)))
          (local.set $ptr (i32.load (i32.const 1028)))
          (local.set $len (i32.load (i32.const 1032)))
          (i32.store8 (i32.const 512) (i32.const 0))
          (i32.store (i32.const 516) (local.get $ptr))
          (i32.store (i32.const 520) (local.get $len))
          (if (i32.eqz (local.get $tag))
            (then
              (i32.store8 (i32.const 256) (i32.const 0))
              (i32.store (i32.const 516) (i32.const 256))
              (i32.store (i32.const 520) (i32.const 1))
            )
          )
          (i32.const 512)
        )
      )
      (core instance $impl_inst (instantiate $guest
        (with "m" (instance $mem_inst))
        (with "b" (instance (export "exists" (func $exists-f))))
      ))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let blob_wasm = wat::parse_str(&blob_wat).expect("parse blob timeout component");
  let gate = Arc::new((Mutex::new(false), Condvar::new()));
  let _gate_guard = GateGuard(Arc::clone(&gate));
  let blob_limits = WasmResourceLimits { max_call_duration: Some(Duration::from_millis(20)), ..WasmResourceLimits::default() };
  let blob_loader = permissive_loader(blob_limits).with_blob_store(BlobStore::with_backend(GatedBlobBackend { gate: Arc::clone(&gate) })).with_allowed_blob_containers(["bucket"]);
  let blob_ctx = Context::new();
  let (blob_fiber, blob_handle) = mount_loaded(&blob_ctx, &blob_loader, "blob-timeout", blob_wasm).await.expect("mount blob");
  let blob_res = blob_handle.call_service("b", "exists", Vec::new()).await;
  drop(_gate_guard);
  match blob_res {
    Ok(blob_out) => {
      let blob_msg = String::from_utf8_lossy(&blob_out);
      assert!(blob_msg.contains("timed out"), "hanging blobstore hostcall must fail with timeout under max_call_duration, got: {blob_msg:?}");
    }
    Err(err) => {
      assert!(err.to_string().to_lowercase().contains("timed out") || err.to_string().to_lowercase().contains("timeout"), "expected timeout error, got: {err}");
    }
  }
  blob_fiber.dispose().await.unwrap();
}

#[cfg(feature = "wasi-cloud")]
#[tokio::test]
async fn composed_dependency_capabilities_isolated_from_root() {
  use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, OK_UNIT_WAT, mem_mod_wat};
  use cordis_package_wasm::{SecretsStore, WasmCapabilitySet, WasmComponentDependency, WasmSource};

  // Helper that builds a dependency component exporting `<iface>::try-get(key: string) -> u32`
  // returning 1 if `wasmcloud:secrets/store.get(key)` succeeded and 0 if denied/errored.
  let build_secret_reader_dep = |iface: &str| -> Vec<u8> {
    let mem = mem_mod_wat(2, 8192, "");
    let wat = format!(
      r#"(component
        (import "wasmcloud:secrets/store@0.1.0-draft" (instance $sec-store
          (type $se-def (variant (case "upstream" string) (case "io" string) (case "not-found")))
          (export "secrets-error" (type $se (eq $se-def)))
          (export "secret" (type $secret (sub resource)))
          (export "get" (func (param "key" string) (result (result (own $secret) (error $se)))))
        ))
        (alias export $sec-store "secret" (type $secret-ty))
        (alias export $sec-store "get" (func $sec-get))
        {mem}
        (core func $c-get (canon lower (func $sec-get) (memory $memory) (realloc $realloc)))
        (core func $c-drop (canon resource.drop $secret-ty))
        (core module $impl
          (import "m" "memory" (memory 2))
          (import "s" "get" (func $get (param i32 i32 i32)))
          (import "s" "drop" (func $drop (param i32)))
          (func (export "try-get") (param $ptr i32) (param $len i32) (result i32)
            (call $get (local.get $ptr) (local.get $len) (i32.const 1024))
            (if (result i32) (i32.eqz (i32.load8_u (i32.const 1024)))
              (then
                (call $drop (i32.load (i32.const 1028)))
                (i32.const 1)
              )
              (else (i32.const 0))
            )
          )
        )
        (core instance $i (instantiate $impl
          (with "m" (instance $mem_inst))
          (with "s" (instance (export "get" (func $c-get)) (export "drop" (func $c-drop))))
        ))
        (func $f-try (param "key" string) (result u32) (canon lift (core func $i "try-get") (memory $memory) (realloc $realloc)))
        (instance $exp (export "try-get" (func $f-try)))
        (export "{iface}" (instance $exp))
      )"#
    );
    wat::parse_str(&wat).expect("parse secret reader dep")
  };

  let unpriv_dep_wasm = build_secret_reader_dep("acme:iso/unpriv@0.1.0");
  let scoped_dep_wasm = build_secret_reader_dep("acme:iso/scoped@0.1.0");

  // Root reads `root_key` itself (expects 1), asks unpriv-dep to read `root_key` (expects 0),
  // asks scoped-dep to read `dep_key` (expects 1) and `root_key` (expects 0).
  let root_mem = mem_mod_wat(
    2, 8192, r#"
      (data (i32.const 4096) "root_key")
      (data (i32.const 4112) "dep_key")
    "#,
  );
  let root_wat = format!(
    r#"(component
      (import "wasmcloud:secrets/store@0.1.0-draft" (instance $sec-store
        (type $se-def (variant (case "upstream" string) (case "io" string) (case "not-found")))
        (export "secrets-error" (type $se (eq $se-def)))
        (export "secret" (type $secret (sub resource)))
        (export "get" (func (param "key" string) (result (result (own $secret) (error $se)))))
      ))
      (alias export $sec-store "secret" (type $secret-ty))
      (alias export $sec-store "get" (func $sec-get))
      (import "acme:iso/unpriv@0.1.0" (instance $unpriv
        (export "try-get" (func (param "key" string) (result u32)))
      ))
      (import "acme:iso/scoped@0.1.0" (instance $scoped
        (export "try-get" (func (param "key" string) (result u32)))
      ))
      {root_mem}
      (core func $c-get (canon lower (func $sec-get) (memory $memory) (realloc $realloc)))
      (core func $c-drop (canon resource.drop $secret-ty))
      (core func $c-unpriv (canon lower (func $unpriv "try-get") (memory $memory) (realloc $realloc)))
      (core func $c-scoped (canon lower (func $scoped "try-get") (memory $memory) (realloc $realloc)))
      (core module $guest
        (import "m" "memory" (memory 2))
        (import "s" "get" (func $get (param i32 i32 i32)))
        (import "s" "drop" (func $drop (param i32)))
        (import "u" "try-get" (func $unpriv_try (param i32 i32) (result i32)))
        (import "k" "try-get" (func $scoped_try (param i32 i32) (result i32)))
        (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "dispose"))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
          ;; byte 0: root reads root_key (expect 1)
          (call $get (i32.const 4096) (i32.const 8) (i32.const 1024))
          (if (i32.eqz (i32.load8_u (i32.const 1024)))
            (then
              (call $drop (i32.load (i32.const 1028)))
              (i32.store8 (i32.const 256) (i32.const 1))
            )
            (else (i32.store8 (i32.const 256) (i32.const 0)))
          )
          ;; byte 1: unpriv-dep reads root_key (expect 0 - isolated from root!)
          (i32.store8 (i32.const 257) (call $unpriv_try (i32.const 4096) (i32.const 8)))
          ;; byte 2: scoped-dep reads dep_key (expect 1 - explicitly granted)
          (i32.store8 (i32.const 258) (call $scoped_try (i32.const 4112) (i32.const 7)))
          ;; byte 3: scoped-dep reads root_key (expect 0 - not in scoped-dep's grant)
          (i32.store8 (i32.const 259) (call $scoped_try (i32.const 4096) (i32.const 8)))
          ;; byte 4: root reads root_key again after dep calls to verify root scope restored (expect 1)
          (call $get (i32.const 4096) (i32.const 8) (i32.const 1024))
          (if (i32.eqz (i32.load8_u (i32.const 1024)))
            (then
              (call $drop (i32.load (i32.const 1028)))
              (i32.store8 (i32.const 260) (i32.const 1))
            )
            (else (i32.store8 (i32.const 260) (i32.const 0)))
          )
          (i32.store8 (i32.const 512) (i32.const 0))
          (i32.store (i32.const 516) (i32.const 256))
          (i32.store (i32.const 520) (i32.const 5))
          (i32.const 512)
        )
      )
      (core instance $impl_inst (instantiate $guest
        (with "m" (instance $mem_inst))
        (with "s" (instance (export "get" (func $c-get)) (export "drop" (func $c-drop))))
        (with "u" (instance (export "try-get" (func $c-unpriv))))
        (with "k" (instance (export "try-get" (func $c-scoped))))
      ))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let root_wasm = wat::parse_str(&root_wat).expect("parse isolation root");

  let secrets = SecretsStore::new();
  secrets.set_string("root_key", "r-val");
  secrets.set_string("dep_key", "d-val");
  let unpriv_dep = WasmComponentDependency::new("unpriv-dep", unpriv_dep_wasm);
  let scoped_dep = WasmComponentDependency::new("scoped-dep", scoped_dep_wasm).with_capabilities(WasmCapabilitySet::deny_all().with_allowed_secrets(["dep_key"]));

  let loader = permissive_loader(WasmResourceLimits { max_memories: 8, ..WasmResourceLimits::default() })
    .with_secrets_store(secrets)
    .with_allowed_secrets(["root_key", "dep_key"])
    .with_dependency(unpriv_dep)
    .with_dependency(scoped_dep);
  let root_manifest = WasmPluginManifest::new("iso-root").with_allowed_secrets(["root_key"]);
  let compiled = loader.compile(WasmSource::bytes("iso-root", root_wasm), CompileOptions::new().with_manifest(root_manifest.clone())).await.expect("compile").expect("compiled");
  let ctx = Context::new();
  let (fiber, handle, _) = mount_compiled(&ctx, &loader, compiled, Inject::default(), Some(root_manifest), WasmPluginConfig::default(), None).await;

  let out = handle.call_service("iso", "check", Vec::new()).await.expect("isolation check call succeeds");
  assert_eq!(out, vec![1, 0, 1, 0, 1], "expected [root_ok=1, unpriv_root=0, scoped_dep=1, scoped_root=0, root_restored=1], got: {out:?}");
  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn composed_state_digest_tracks_dep_policy_changes_while_reusing_bytecode_cache() {
  use cordis_package_wasm::{WasmCapabilitySet, WasmComponentDependency, WasmSource};

  let (leaf_wasm, root_wasm) = build_leaf_and_root_pair(11);
  let loader_a = permissive_loader(WasmResourceLimits::default()).with_dependency(WasmComponentDependency::new("leaf", leaf_wasm.clone()).with_capabilities(WasmCapabilitySet::deny_all()));
  let c1 = loader_a.compile(WasmSource::bytes("root", root_wasm.clone()), CompileOptions::default()).await.expect("compile c1").expect("c1");

  // Changing dependency capabilities changes composition_state_digest while keeping bytecode digest() identical.
  let loader_b = permissive_loader(WasmResourceLimits::default())
    .with_dependency(WasmComponentDependency::new("leaf", leaf_wasm).with_capabilities(WasmCapabilitySet::deny_all().with_allowed_env(["ALLOWED_KEY"])));
  let c2 = loader_b
    .compile(WasmSource::bytes("root", root_wasm.clone()), CompileOptions::new().with_skip_if_digest(Some(c1.composition_state_digest())))
    .await
    .expect("compile c2")
    .expect("policy change must not be skipped by skip_if_digest");
  assert_eq!(c1.digest(), c1.composition_state_digest());
  assert_eq!(c2.digest(), c2.composition_state_digest());
  assert_ne!(c2.composition_state_digest(), c1.composition_state_digest(), "composition_state_digest must change when dependency capabilities change");

  // Passing c2.composition_state_digest() to loader_b skips recompilation.
  let skipped =
    loader_b.compile(WasmSource::bytes("root", root_wasm), CompileOptions::new().with_skip_if_digest(Some(c2.composition_state_digest()))).await.expect("skip check with matching state digest");
  assert!(skipped.is_none(), "unchanged root + dep policy must skip recompilation");
}

#[cfg(feature = "wasi-cloud")]
#[tokio::test]
async fn composed_call_failure_after_unwrap_drops_owned_and_borrowed_resources() {
  use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, OK_UNIT_WAT, mem_mod_wat};
  use cordis_package_wasm::{SecretValue, SecretsBackend, SecretsError, SecretsFuture, SecretsStore, WasmCapabilitySet, WasmComponentDependency, WasmRpcCallerContext, WasmSource};
  use std::sync::atomic::{AtomicUsize, Ordering};

  struct DtorCounter(AtomicUsize);
  impl SecretsBackend for DtorCounter {
    fn get<'a>(&'a self, _caller: &'a WasmRpcCallerContext, key: &'a str, _field: Option<&'a str>) -> SecretsFuture<'a, SecretValue> {
      if key == "dtor" {
        self.0.fetch_add(1, Ordering::AcqRel);
      }
      Box::pin(async { Err(SecretsError::NotFound) })
    }
  }

  // Owner dep (slot 0) exports `counter` whose dtor increments DtorCounter.
  let owner_wasm = wat::parse_str(
    r#"(component
      (import "wasmcloud:secrets/store@0.1.0-draft" (instance $sec-store
        (type $se-def (variant (case "upstream" string) (case "io" string) (case "not-found")))
        (export "secrets-error" (type $se (eq $se-def)))
        (export "secret" (type $secret (sub resource)))
        (export "get" (func (param "key" string) (result (result (own $secret) (error $se)))))
      ))
      (component $iface
        (import "sec" (instance $sec
          (type $se-def (variant (case "upstream" string) (case "io" string) (case "not-found")))
          (export "secrets-error" (type $se (eq $se-def)))
          (export "secret" (type $secret (sub resource)))
          (export "get" (func (param "key" string) (result (result (own $secret) (error $se)))))
        ))
        (alias export $sec "get" (func $sec-get))
        (core module $impl
          (memory (export "memory") 1)
          (data (i32.const 512) "dtor")
          (global $next (mut i32) (i32.const 1))
          (global $bump (mut i32) (i32.const 4096))
          (func (export "realloc") (param i32 i32 i32 i32) (result i32)
            (local $p i32)
            (local.set $p (global.get $bump))
            (global.set $bump (i32.and (i32.add (i32.add (local.get $p) (local.get 3)) (i32.const 7)) (i32.const -8)))
            (local.get $p)
          )
          (func (export "ctor") (param $init i32) (result i32)
            (local $id i32)
            (local.set $id (global.get $next))
            (global.set $next (i32.add (local.get $id) (i32.const 1)))
            (local.get $id)
          )
        )
        (core instance $i (instantiate $impl))
        (alias core export $i "memory" (core memory $mem))
        (alias core export $i "realloc" (core func $realloc))
        (core func $c-get (canon lower (func $sec-get) (memory $mem) (realloc $realloc)))
        (core module $dtor_mod
          (import "s" "get" (func $get (param i32 i32 i32)))
          (func (export "dtor") (param $rep i32)
            (call $get (i32.const 512) (i32.const 4) (i32.const 768))
          )
        )
        (core instance $dm (instantiate $dtor_mod (with "s" (instance (export "get" (func $c-get))))))
        (alias core export $dm "dtor" (core func $dtor))
        (type $counter (resource (rep i32) (dtor (core func $dtor))))
        (core func $new (canon resource.new $counter))
        (core module $shim
          (import "i" "ctor" (func $c (param i32) (result i32)))
          (import "r" "new" (func $new (param i32) (result i32)))
          (func (export "ctor") (param i32) (result i32) (call $new (call $c (local.get 0))))
        )
        (core instance $s (instantiate $shim (with "i" (instance $i)) (with "r" (instance (export "new" (func $new))))))
        (export $c_exp "counter" (type $counter))
        (func $f_ctor (param "init" u32) (result (own $c_exp)) (canon lift (core func $s "ctor")))
        (export "[constructor]counter" (func $f_ctor))
      )
      (instance $exp (instantiate $iface (with "sec" (instance $sec-store))))
      (export "acme:fail/counter@0.1.0" (instance $exp))
    )"#,
  )
  .expect("parse owner dep component");

  // Failing consumer dep (slot 1): imports `counter` and exports:
  // 1. `consume-bad-realloc(payload, borrow<counter>, own<counter>)` whose realloc returns OOB.
  // 2. `consume-trap-body(b: borrow<counter>, o: own<counter>)` which traps inside the callee.
  let consumer_wasm = wat::parse_str(
    r#"(component
      (import "acme:fail/counter@0.1.0" (instance $ctr
        (export "counter" (type $counter (sub resource)))
      ))
      (alias export $ctr "counter" (type $ctr_ty))
      (core module $impl
        (memory (export "memory") 1)
        (func (export "realloc_oob") (param i32 i32 i32 i32) (result i32) (i32.const 2147483632))
        (func (export "consume") (param i32 i32 i32 i32) (result i32) (i32.const 0))
      )
      (core instance $i (instantiate $impl))
      (alias core export $i "memory" (core memory $mem))
      (alias core export $i "realloc_oob" (core func $realloc_oob))
      (func $f_consume (param "payload" string) (param "b" (borrow $ctr_ty)) (param "o" (own $ctr_ty)) (result u32)
        (canon lift (core func $i "consume") (memory $mem) (realloc $realloc_oob))
      )
      (instance $exp (export "consume-bad-realloc" (func $f_consume)))
      (export "acme:fail/consumer@0.1.0" (instance $exp))
    )"#,
  )
  .expect("parse consumer dep component");

  // Also test direct owner dep where param 0 is own<counter> (unwrapped via unwrap_composed_resource),
  // param 1 is borrow<counter>, and param 2 triggers a translation depth-limit failure (depth 33 > MAX_VAL_ESTIMATE_DEPTH=32).
  let mut deep_type_defs = String::from("(type $d0 u32)\n");
  for i in 1..=33 {
    deep_type_defs.push_str(&format!("(type $d{i} (option $d{}))\n", i - 1));
  }
  let deep_owner_wat = format!(
    r#"(component
      (import "wasmcloud:secrets/store@0.1.0-draft" (instance $sec-store
        (type $se-def (variant (case "upstream" string) (case "io" string) (case "not-found")))
        (export "secrets-error" (type $se (eq $se-def)))
        (export "secret" (type $secret (sub resource)))
        (export "get" (func (param "key" string) (result (result (own $secret) (error $se)))))
      ))
      (component $iface
        (import "sec" (instance $sec
          (type $se-def (variant (case "upstream" string) (case "io" string) (case "not-found")))
          (export "secrets-error" (type $se (eq $se-def)))
          (export "secret" (type $secret (sub resource)))
          (export "get" (func (param "key" string) (result (result (own $secret) (error $se)))))
        ))
        (alias export $sec "get" (func $sec-get))
        (core module $impl
          (memory (export "memory") 1)
          (data (i32.const 512) "dtor")
          (global $next (mut i32) (i32.const 1))
          (global $bump (mut i32) (i32.const 4096))
          (func (export "realloc") (param i32 i32 i32 i32) (result i32)
            (local $p i32)
            (local.set $p (global.get $bump))
            (global.set $bump (i32.and (i32.add (i32.add (local.get $p) (local.get 3)) (i32.const 7)) (i32.const -8)))
            (local.get $p)
          )
          (func (export "ctor") (param $init i32) (result i32)
            (local $id i32)
            (local.set $id (global.get $next))
            (global.set $next (i32.add (local.get $id) (i32.const 1)))
            (local.get $id)
          )
          (func (export "consume_deep") (param i32) (result i32) (i32.const 0))
        )
        (core instance $i (instantiate $impl))
        (alias core export $i "memory" (core memory $mem))
        (alias core export $i "realloc" (core func $realloc))
        (core func $c-get (canon lower (func $sec-get) (memory $mem) (realloc $realloc)))
        (core module $dtor_mod
          (import "s" "get" (func $get (param i32 i32 i32)))
          (func (export "dtor") (param $rep i32)
            (call $get (i32.const 512) (i32.const 4) (i32.const 768))
          )
        )
        (core instance $dm (instantiate $dtor_mod (with "s" (instance (export "get" (func $c-get))))))
        (alias core export $dm "dtor" (core func $dtor))
        (type $counter (resource (rep i32) (dtor (core func $dtor))))
        (core func $new (canon resource.new $counter))
        (core module $shim
          (import "i" "ctor" (func $c (param i32) (result i32)))
          (import "i" "consume_deep" (func $cd (param i32) (result i32)))
          (import "r" "new" (func $new (param i32) (result i32)))
          (func (export "ctor") (param i32) (result i32) (call $new (call $c (local.get 0))))
          (func (export "consume_deep") (param i32) (result i32) (call $cd (local.get 0)))
        )
        (core instance $s (instantiate $shim (with "i" (instance $i)) (with "r" (instance (export "new" (func $new))))))
        {deep_type_defs}
        (export $c_exp "counter" (type $counter))
        (func $f_ctor (param "init" u32) (result (own $c_exp)) (canon lift (core func $s "ctor")))
        (func $f_deep (param "o" (own $c_exp)) (param "b" (borrow $c_exp)) (param "deep" $d33) (result u32)
          (canon lift (core func $s "consume_deep") (memory $mem) (realloc $realloc))
        )
        (export "[constructor]counter" (func $f_ctor))
        (export "consume-deep" (func $f_deep))
      )
      (instance $exp (instantiate $iface (with "sec" (instance $sec-store))))
      (export "acme:fail/deep@0.1.0" (instance $exp))
    )"#
  );
  let deep_owner_wasm = wat::parse_str(&deep_owner_wat).expect("parse deep owner dep");

  let mem = mem_mod_wat(1, 4096, r#"(data (i32.const 1024) "boom")"#);
  let root_wat = format!(
    r#"(component
      (import "acme:fail/counter@0.1.0" (instance $ctr
        (export "counter" (type $counter (sub resource)))
        (export "[constructor]counter" (func (param "init" u32) (result (own $counter))))
      ))
      (alias export $ctr "counter" (type $ctr_ty))
      (alias export $ctr "[constructor]counter" (func $ctor))
      (import "acme:fail/consumer@0.1.0" (instance $cons
        (export "consume-bad-realloc" (func (param "payload" string) (param "b" (borrow $ctr_ty)) (param "o" (own $ctr_ty)) (result u32)))
      ))
      (alias export $cons "consume-bad-realloc" (func $consume))
      (import "acme:fail/deep@0.1.0" (instance $deep_inst
        {deep_type_defs}
        (export "counter" (type $dcounter (sub resource)))
        (export "[constructor]counter" (func (param "init" u32) (result (own $dcounter))))
        (export "consume-deep" (func (param "o" (own $dcounter)) (param "b" (borrow $dcounter)) (param "deep" $d33) (result u32)))
      ))
      (alias export $deep_inst "[constructor]counter" (func $dctor))
      (alias export $deep_inst "consume-deep" (func $dconsume))
      {mem}
      (core func $c_ctor (canon lower (func $ctor)))
      (core func $c_consume (canon lower (func $consume) (memory $memory) (realloc $realloc)))
      (core func $c_dctor (canon lower (func $dctor)))
      (core func $c_dconsume (canon lower (func $dconsume) (memory $memory) (realloc $realloc)))
      (core module $guest
        (import "m" "memory" (memory 1))
        (import "c" "ctor" (func $ctor (param i32) (result i32)))
        (import "c" "consume" (func $consume (param i32 i32 i32 i32) (result i32)))
        (import "d" "ctor" (func $dctor (param i32) (result i32)))
        (import "d" "consume" (func $dconsume (param i32) (result i32)))
        (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "dispose"))
        ;; method len 4 ("fail") => realloc_oob failing downstream call; len 4 != ("deep_...") => mid-translation failure after unwrap.
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
          (local $h1 i32) (local $h2 i32)
          (if (i32.eq (local.get 3) (i32.const 4))
            (then
              (local.set $h1 (call $ctor (i32.const 1)))
              (local.set $h2 (call $ctor (i32.const 2)))
              (drop (call $consume (i32.const 1024) (i32.const 4) (local.get $h1) (local.get $h2)))
            )
            (else
              (local.set $h1 (call $dctor (i32.const 1)))
              (local.set $h2 (call $dctor (i32.const 2)))
              ;; Memory at 2048 holds: own h2 at +0, borrow h1 at +4, and 33 4-byte-aligned Some(1) discriminants + u32(7) at +140.
              (i32.store (i32.const 2048) (local.get $h2))
              (i32.store (i32.const 2052) (local.get $h1))
              (local.set $h1 (i32.const 0))
              (loop $fill
                (i32.store (i32.add (i32.const 2056) (i32.mul (local.get $h1) (i32.const 4))) (i32.const 1))
                (local.set $h1 (i32.add (local.get $h1) (i32.const 1)))
                (br_if $fill (i32.lt_u (local.get $h1) (i32.const 33)))
              )
              (i32.store (i32.const 2188) (i32.const 7))
              (drop (call $dconsume (i32.const 2048)))
            )
          )
          (i32.store8 (i32.const 512) (i32.const 0))
          (i32.store (i32.const 516) (i32.const 256))
          (i32.store (i32.const 520) (i32.const 0))
          (i32.const 512)
        )
      )
      (core instance $impl_inst (instantiate $guest
        (with "m" (instance $mem_inst))
        (with "c" (instance (export "ctor" (func $c_ctor)) (export "consume" (func $c_consume))))
        (with "d" (instance (export "ctor" (func $c_dctor)) (export "consume" (func $c_dconsume))))
      ))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let root_wasm = wat::parse_str(&root_wat).expect("parse bad-realloc root component");

  let counter = Arc::new(DtorCounter(AtomicUsize::new(0)));
  let secrets = SecretsStore::from_backend(Arc::clone(&counter) as Arc<dyn SecretsBackend>);
  let owner_dep = WasmComponentDependency::new("owner-dep", owner_wasm).with_capabilities(WasmCapabilitySet::deny_all().with_allowed_secrets(["dtor"]));
  let consumer_dep = WasmComponentDependency::new("consumer-dep", consumer_wasm).with_capabilities(WasmCapabilitySet::deny_all());
  let deep_owner_dep = WasmComponentDependency::new("deep-owner-dep", deep_owner_wasm).with_capabilities(WasmCapabilitySet::deny_all().with_allowed_secrets(["dtor"]));
  let limits = WasmResourceLimits { max_memories: 8, ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits).with_secrets_store(secrets).with_allowed_secrets(["dtor"]).with_dependency(owner_dep).with_dependency(consumer_dep).with_dependency(deep_owner_dep);
  let compiled = loader.compile(WasmSource::bytes("bad-realloc-root", root_wasm), CompileOptions::default()).await.expect("compile").expect("compiled");
  let ctx = Context::new();
  let (fiber, handle, _) = mount_compiled(&ctx, &loader, compiled, Inject::default(), None, WasmPluginConfig::default(), None).await;

  // 1. Mid-translation failure after unwrap_composed_resource must drop the unwrapped owned resource (dtor runs)
  // and clean up the borrowed param without double-dropping it.
  let err_deep = handle.call_service("s", "deep_fail", Vec::new()).await.expect_err("depth limit must fail composed call");
  assert!(err_deep.to_string().contains("depth"), "unexpected depth error: {err_deep}");
  assert_eq!(counter.0.load(Ordering::Acquire), 1, "unwrapped owned resource destructor must run on mid-translation failure without double-dropping borrowed param");

  // 2. Failing downstream call_async (oob realloc) must clean up owned + borrowed params without borrow-leak trap.
  let err_realloc = handle.call_service("s", "fail", Vec::new()).await.expect_err("oob realloc must fail composed call");
  assert!(err_realloc.to_string().contains("realloc") || err_realloc.to_string().contains("memory"), "unexpected realloc error: {err_realloc}");
  assert!(!err_realloc.to_string().contains("borrow handles still remain"), "borrowed params must be cleaned up on failing downstream call: {err_realloc}");

  fiber.dispose().await.unwrap();
}

#[cfg(feature = "wasi-cloud")]
#[tokio::test]
async fn composed_cross_dependency_drop_while_owner_scope_active_does_not_trap() {
  use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, OK_UNIT_WAT, mem_mod_wat};
  use cordis_package_wasm::{SecretValue, SecretsBackend, SecretsError, SecretsFuture, SecretsStore, WasmCapabilitySet, WasmComponentDependency, WasmRpcCallerContext, WasmSource};
  use std::sync::atomic::{AtomicUsize, Ordering};

  struct ScopedDtorTracker {
    leaf_dtors: AtomicUsize,
    mid_dtors: AtomicUsize,
  }
  impl SecretsBackend for ScopedDtorTracker {
    fn get<'a>(&'a self, _caller: &'a WasmRpcCallerContext, key: &'a str, _field: Option<&'a str>) -> SecretsFuture<'a, SecretValue> {
      match key {
        "leaf_dtor" => {
          self.leaf_dtors.fetch_add(1, Ordering::AcqRel);
        }
        "mid_dtor" => {
          self.mid_dtors.fetch_add(1, Ordering::AcqRel);
        }
        _ => {}
      }
      Box::pin(async { Err(SecretsError::NotFound) })
    }
  }

  // Leaf dep (slot 0): exports `leaf-tok` whose dtor accesses secret "leaf_dtor".
  let leaf_wasm = wat::parse_str(
    r#"(component
      (import "wasmcloud:secrets/store@0.1.0-draft" (instance $sec-store
        (type $se-def (variant (case "upstream" string) (case "io" string) (case "not-found")))
        (export "secrets-error" (type $se (eq $se-def)))
        (export "secret" (type $secret (sub resource)))
        (export "get" (func (param "key" string) (result (result (own $secret) (error $se)))))
      ))
      (component $iface
        (import "sec" (instance $sec
          (type $se-def (variant (case "upstream" string) (case "io" string) (case "not-found")))
          (export "secrets-error" (type $se (eq $se-def)))
          (export "secret" (type $secret (sub resource)))
          (export "get" (func (param "key" string) (result (result (own $secret) (error $se)))))
        ))
        (alias export $sec "get" (func $sec-get))
        (core module $impl
          (memory (export "memory") 1)
          (data (i32.const 512) "leaf_dtor")
          (global $next (mut i32) (i32.const 1))
          (global $bump (mut i32) (i32.const 4096))
          (func (export "realloc") (param i32 i32 i32 i32) (result i32)
            (local $p i32)
            (local.set $p (global.get $bump))
            (global.set $bump (i32.and (i32.add (i32.add (local.get $p) (local.get 3)) (i32.const 7)) (i32.const -8)))
            (local.get $p)
          )
          (func (export "ctor") (result i32)
            (local $id i32)
            (local.set $id (global.get $next))
            (global.set $next (i32.add (local.get $id) (i32.const 1)))
            (local.get $id)
          )
        )
        (core instance $i (instantiate $impl))
        (alias core export $i "memory" (core memory $mem))
        (alias core export $i "realloc" (core func $realloc))
        (core func $c-get (canon lower (func $sec-get) (memory $mem) (realloc $realloc)))
        (core module $dtor_mod
          (import "s" "get" (func $get (param i32 i32 i32)))
          (func (export "dtor") (param $rep i32)
            (call $get (i32.const 512) (i32.const 9) (i32.const 768))
          )
        )
        (core instance $dm (instantiate $dtor_mod (with "s" (instance (export "get" (func $c-get))))))
        (alias core export $dm "dtor" (core func $dtor))
        (type $tok (resource (rep i32) (dtor (core func $dtor))))
        (core func $new (canon resource.new $tok))
        (core module $shim
          (import "i" "ctor" (func $c (result i32)))
          (import "r" "new" (func $new (param i32) (result i32)))
          (func (export "ctor") (result i32) (call $new (call $c)))
        )
        (core instance $s (instantiate $shim (with "i" (instance $i)) (with "r" (instance (export "new" (func $new))))))
        (export $t_exp "leaf-tok" (type $tok))
        (func $f_ctor (result (own $t_exp)) (canon lift (core func $s "ctor")))
        (export "[constructor]leaf-tok" (func $f_ctor))
      )
      (instance $exp (instantiate $iface (with "sec" (instance $sec-store))))
      (export "acme:nested/leaf@0.1.0" (instance $exp))
    )"#,
  )
  .expect("parse leaf dep");

  // Mid dep (slot 1): imports `leaf-tok` and exports `holder` whose dtor accesses "mid_dtor" and drops its owned `leaf-tok`,
  // plus `make-and-drop-leaf` which creates and drops `leaf-tok` while Mid's dep scope is active.
  let mid_wasm = wat::parse_str(
    r#"(component
      (import "wasmcloud:secrets/store@0.1.0-draft" (instance $sec-store
        (type $se-def (variant (case "upstream" string) (case "io" string) (case "not-found")))
        (export "secrets-error" (type $se (eq $se-def)))
        (export "secret" (type $secret (sub resource)))
        (export "get" (func (param "key" string) (result (result (own $secret) (error $se)))))
      ))
      (import "acme:nested/leaf@0.1.0" (instance $leaf-in
        (export "leaf-tok" (type $leaf-tok (sub resource)))
        (export "[constructor]leaf-tok" (func (result (own $leaf-tok))))
      ))
      (component $iface
        (import "sec" (instance $sec
          (type $se-def (variant (case "upstream" string) (case "io" string) (case "not-found")))
          (export "secrets-error" (type $se (eq $se-def)))
          (export "secret" (type $secret (sub resource)))
          (export "get" (func (param "key" string) (result (result (own $secret) (error $se)))))
        ))
        (import "leaf" (instance $leaf
          (export "leaf-tok" (type $leaf-tok (sub resource)))
          (export "[constructor]leaf-tok" (func (result (own $leaf-tok))))
        ))
        (alias export $leaf "leaf-tok" (type $lt_ty))
        (alias export $leaf "[constructor]leaf-tok" (func $lt_ctor_f))
        (alias export $sec "get" (func $sec-get))
        (core module $impl
          (memory (export "memory") 1)
          (data (i32.const 512) "mid_dtor")
          (global $bump (mut i32) (i32.const 4096))
          (func (export "realloc") (param i32 i32 i32 i32) (result i32)
            (local $p i32)
            (local.set $p (global.get $bump))
            (global.set $bump (i32.and (i32.add (i32.add (local.get $p) (local.get 3)) (i32.const 7)) (i32.const -8)))
            (local.get $p)
          )
        )
        (core instance $i (instantiate $impl))
        (alias core export $i "memory" (core memory $mem))
        (alias core export $i "realloc" (core func $realloc))
        (core func $c-get (canon lower (func $sec-get) (memory $mem) (realloc $realloc)))
        (core func $c-lt-ctor (canon lower (func $lt_ctor_f)))
        (core func $c-lt-drop (canon resource.drop $lt_ty))
        (core module $dtor_mod
          (import "s" "get" (func $get (param i32 i32 i32)))
          (import "l" "drop" (func $lt_drop (param i32)))
          (func (export "dtor") (param $leaf_handle i32)
            (call $get (i32.const 512) (i32.const 8) (i32.const 768))
            (call $lt_drop (local.get $leaf_handle))
          )
        )
        (core instance $dm (instantiate $dtor_mod
          (with "s" (instance (export "get" (func $c-get))))
          (with "l" (instance (export "drop" (func $c-lt-drop))))
        ))
        (alias core export $dm "dtor" (core func $dtor))
        (type $holder (resource (rep i32) (dtor (core func $dtor))))
        (core func $h_new (canon resource.new $holder))
        (core module $shim
          (import "l" "ctor" (func $lt_ctor (result i32)))
          (import "l" "drop" (func $lt_drop (param i32)))
          (import "h" "new" (func $h_new (param i32) (result i32)))
          (func (export "ctor") (result i32) (call $h_new (call $lt_ctor)))
          (func (export "make_and_drop") (result i32)
            (call $lt_drop (call $lt_ctor))
            (i32.const 7)
          )
        )
        (core instance $s (instantiate $shim
          (with "l" (instance (export "ctor" (func $c-lt-ctor)) (export "drop" (func $c-lt-drop))))
          (with "h" (instance (export "new" (func $h_new))))
        ))
        (export $h_exp "holder" (type $holder))
        (func $f_ctor (result (own $h_exp)) (canon lift (core func $s "ctor")))
        (func $f_mad (result u32) (canon lift (core func $s "make_and_drop")))
        (export "[constructor]holder" (func $f_ctor))
        (export "make-and-drop-leaf" (func $f_mad))
      )
      (instance $exp (instantiate $iface (with "sec" (instance $sec-store)) (with "leaf" (instance $leaf-in))))
      (export "acme:nested/mid@0.1.0" (instance $exp))
    )"#,
  )
  .expect("parse mid dep");

  let mem = mem_mod_wat(1, 1024, "");
  let root_wat = format!(
    r#"(component
      (import "acme:nested/mid@0.1.0" (instance $mid
        (export "holder" (type $holder (sub resource)))
        (export "[constructor]holder" (func (result (own $holder))))
        (export "make-and-drop-leaf" (func (result u32)))
      ))
      (alias export $mid "holder" (type $h_ty))
      (alias export $mid "[constructor]holder" (func $h_ctor_f))
      (alias export $mid "make-and-drop-leaf" (func $mad_f))
      {mem}
      (core func $c_h_ctor (canon lower (func $h_ctor_f)))
      (core func $c_h_drop (canon resource.drop $h_ty))
      (core func $c_mad (canon lower (func $mad_f)))
      (core module $guest
        (import "m" "memory" (memory 1))
        (import "d" "ctor" (func $h_ctor (result i32)))
        (import "d" "drop" (func $h_drop (param i32)))
        (import "d" "mad" (func $mad (result i32)))
        (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "dispose"))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
          (local $v i32)
          ;; 1. Create holder (which owns leaf-tok) and drop it -> triggers Mid dtor -> Leaf dtor across active dep scopes.
          (call $h_drop (call $h_ctor))
          ;; 2. Create and drop leaf-tok inside active Mid scope.
          (local.set $v (call $mad))
          (i32.store (i32.const 256) (local.get $v))
          (i32.store8 (i32.const 512) (i32.const 0))
          (i32.store (i32.const 516) (i32.const 256))
          (i32.store (i32.const 520) (i32.const 4))
          (i32.const 512)
        )
      )
      (core instance $impl_inst (instantiate $guest
        (with "m" (instance $mem_inst))
        (with "d" (instance (export "ctor" (func $c_h_ctor)) (export "drop" (func $c_h_drop)) (export "mad" (func $c_mad))))
      ))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let root_wasm = wat::parse_str(&root_wat).expect("parse nested root");

  let tracker = Arc::new(ScopedDtorTracker { leaf_dtors: AtomicUsize::new(0), mid_dtors: AtomicUsize::new(0) });
  let secrets = SecretsStore::from_backend(Arc::clone(&tracker) as Arc<dyn SecretsBackend>);
  let leaf_dep = WasmComponentDependency::new("leaf-dep", leaf_wasm).with_capabilities(WasmCapabilitySet::deny_all().with_allowed_secrets(["leaf_dtor"]));
  let mid_dep = WasmComponentDependency::new("mid-dep", mid_wasm).with_capabilities(WasmCapabilitySet::deny_all().with_allowed_secrets(["mid_dtor"]));
  let limits = WasmResourceLimits { max_memories: 8, ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits).with_secrets_store(secrets).with_allowed_secrets(["leaf_dtor", "mid_dtor"]).with_dependency(leaf_dep).with_dependency(mid_dep);
  let compiled = loader.compile(WasmSource::bytes("nested-root", root_wasm), CompileOptions::default()).await.expect("compile").expect("compiled");
  let ctx = Context::new();
  let (fiber, handle, _) = mount_compiled(&ctx, &loader, compiled, Inject::default(), None, WasmPluginConfig::default(), None).await;

  let out = handle.call_service("nested", "run", Vec::new()).await.expect("cross-dep drop must succeed without scope re-entry trap");
  assert_eq!(out, 7u32.to_le_bytes().to_vec());
  assert_eq!(tracker.mid_dtors.load(Ordering::Acquire), 1, "Mid holder dtor must run with Mid's capabilities");
  assert_eq!(tracker.leaf_dtors.load(Ordering::Acquire), 2, "Leaf dtor must run twice (via holder dtor and active Mid drop) with Leaf's capabilities");

  fiber.dispose().await.unwrap();
}
