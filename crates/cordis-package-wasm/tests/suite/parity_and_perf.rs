use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject};
use cordis_package_wasm::{
  CompileOptions, CompiledWasmPlugin, ComponentOptions, WasmCapabilitySet, WasmManifestLimits, WasmPluginConfig, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmResourceLimits,
  WasmRpcService, WasmSource, WasmTrustPolicy, WasmWasiPolicy, WasmWasiPreopenDir, WasmWasiPreopenMode, encode_postcard,
};

use crate::common::{OK_EMPTY_BYTES_WAT, PluginSpec, TempDir, compile_plugin};

async fn compile_bytes(loader: &WasmPluginLoader, name: &str, bytes: Vec<u8>) -> CompiledWasmPlugin {
  loader.compile(WasmSource::Bytes { name: name.to_owned(), bytes }, CompileOptions::default()).await.unwrap().unwrap()
}

#[test]
fn recycling_limits_validate_and_clamp_manifest_overrides() {
  for mut bad in [
    WasmResourceLimits { max_invocations_per_instance: Some(0), ..WasmResourceLimits::default() },
    WasmResourceLimits { max_idle_memory_bytes: Some(0), ..WasmResourceLimits::default() },
    WasmResourceLimits { idle_ttl: Some(Duration::ZERO), ..WasmResourceLimits::default() },
  ] {
    assert!(bad.validate().is_err());
    bad.max_invocations_per_instance = Some(1);
    bad.max_idle_memory_bytes = Some(1024);
    bad.idle_ttl = Some(Duration::from_millis(1));
    assert!(bad.validate().is_ok());
  }

  for bad_manifest in [
    WasmManifestLimits { max_invocations_per_instance: Some(0), ..Default::default() },
    WasmManifestLimits { max_idle_memory_bytes: Some(0), ..Default::default() },
    WasmManifestLimits { idle_ttl_ms: Some(0), ..Default::default() },
  ] {
    assert!(bad_manifest.validate().is_err());
  }

  let host = WasmResourceLimits { max_invocations_per_instance: Some(10), max_idle_memory_bytes: Some(8 * 1024 * 1024), idle_ttl: Some(Duration::from_secs(30)), ..WasmResourceLimits::default() };

  let loosen = WasmManifestLimits { max_invocations_per_instance: Some(100), max_idle_memory_bytes: Some(64 * 1024 * 1024), idle_ttl_ms: Some(120_000), ..Default::default() };
  let clamped = host.apply_manifest_limits(&loosen).unwrap();
  assert_eq!(clamped.max_invocations_per_instance, Some(10));
  assert_eq!(clamped.max_idle_memory_bytes, Some(8 * 1024 * 1024));
  assert_eq!(clamped.idle_ttl, Some(Duration::from_secs(30)));

  let tighten = WasmManifestLimits { max_invocations_per_instance: Some(3), max_idle_memory_bytes: Some(2 * 1024 * 1024), idle_ttl_ms: Some(5_000), ..Default::default() };
  let tightened = host.apply_manifest_limits(&tighten).unwrap();
  assert_eq!(tightened.max_invocations_per_instance, Some(3));
  assert_eq!(tightened.max_idle_memory_bytes, Some(2 * 1024 * 1024));
  assert_eq!(tightened.idle_ttl, Some(Duration::from_secs(5)));
}

#[tokio::test]
async fn instance_recycles_after_max_invocations_per_instance() {
  let wasm = compile_plugin("recycle-invocations", PluginSpec::default());
  let limits = WasmResourceLimits { max_concurrent_instances: 2, max_invocations_per_instance: Some(2), ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let ctx = Context::new();
  let observer = WasmPluginObserver::new();
  let compiled = compile_bytes(&loader, "recycle-inv", wasm).await;
  let component = loader.into_component(compiled, ComponentOptions::default().with_observer(observer.clone())).unwrap();
  let fiber = ctx.components().use_component_with(component, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().unwrap();

  let (_, aff1) = handle.call_service_typed_with_affinity::<(), ()>("svc", "m", &()).await.unwrap();
  handle.call_service_typed_on_instance::<(), ()>(aff1, "svc", "m", &()).await.unwrap();

  let err = handle.call_service_typed_on_instance::<(), ()>(aff1, "svc", "m", &()).await.unwrap_err();
  assert!(err.to_string().contains("recycled or disposed"), "unexpected error: {err}");

  let (_, aff3) = handle.call_service_typed_with_affinity::<(), ()>("svc", "m", &()).await.unwrap();
  assert_ne!(aff3, aff1, "next non-affinity call must use a fresh instance");
  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn instance_recycles_when_memory_exceeds_max_idle_memory_bytes_and_replenishes() {
  let wasm = compile_plugin("recycle-memory", PluginSpec { pages: 1, on_call: &format!("(drop (memory.grow (i32.const 4))) {OK_EMPTY_BYTES_WAT}"), ..PluginSpec::default() });
  let limits = WasmResourceLimits { max_concurrent_instances: 2, min_idle_instances: 1, max_idle_memory_bytes: Some(128 * 1024), ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let ctx = Context::new();
  let observer = WasmPluginObserver::new();
  let compiled = compile_bytes(&loader, "recycle-mem", wasm).await;
  let component = loader.into_component(compiled, ComponentOptions::default().with_observer(observer.clone())).unwrap();
  let fiber = ctx.components().use_component_with(component, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().unwrap();

  let (_, aff1) = handle.call_service_typed_with_affinity::<(), ()>("svc", "grow", &()).await.unwrap();
  let err = handle.call_service_typed_on_instance::<(), ()>(aff1, "svc", "grow", &()).await.unwrap_err();
  assert!(err.to_string().contains("recycled or disposed"), "unexpected error: {err}");

  let (_, aff2) = handle.call_service_typed_with_affinity::<(), ()>("svc", "grow", &()).await.unwrap();
  assert_ne!(aff2, aff1);
  fiber.dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn idle_ttl_evicts_expired_instances_on_checkout_and_affinity() {
  let wasm = compile_plugin("recycle-ttl", PluginSpec::default());
  let limits = WasmResourceLimits { max_concurrent_instances: 2, idle_ttl: Some(Duration::from_secs(10)), ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let ctx = Context::new();
  let observer = WasmPluginObserver::new();
  let compiled = compile_bytes(&loader, "recycle-ttl", wasm).await;
  let component = loader.into_component(compiled, ComponentOptions::default().with_observer(observer.clone())).unwrap();
  let fiber = ctx.components().use_component_with(component, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().unwrap();

  let (_, aff1) = handle.call_service_typed_with_affinity::<(), ()>("svc", "ping", &()).await.unwrap();
  tokio::time::advance(Duration::from_secs(5)).await;
  handle.call_service_typed_on_instance::<(), ()>(aff1, "svc", "ping", &()).await.unwrap();

  tokio::time::advance(Duration::from_secs(11)).await;
  let err = handle.call_service_typed_on_instance::<(), ()>(aff1, "svc", "ping", &()).await.unwrap_err();
  assert!(err.to_string().contains("recycled or disposed"), "unexpected error: {err}");

  let (_, aff3) = handle.call_service_typed_with_affinity::<(), ()>("svc", "ping", &()).await.unwrap();
  assert_ne!(aff3, aff1);

  tokio::time::advance(Duration::from_secs(11)).await;
  let (_, aff4) = handle.call_service_typed_with_affinity::<(), ()>("svc", "ping", &()).await.unwrap();
  assert_ne!(aff4, aff3);
  fiber.dispose().await.unwrap();
}

#[test]
fn wasi_preopen_policy_validates_and_clamps_strictly() {
  assert!(WasmWasiPolicy::default().preopened_dirs.is_empty());

  assert!(WasmWasiPolicy::new().with_read_only_dir("", "/data").validate().is_err());
  assert!(WasmWasiPolicy::new().with_read_only_dir("/tmp", "").validate().is_err());
  assert!(WasmWasiPolicy::new().with_read_only_dir("/tmp/\0bad", "/data").validate().is_err());
  assert!(WasmWasiPolicy::new().with_read_only_dir("/tmp", "/data/\0bad").validate().is_err());
  assert!(WasmWasiPolicy::new().with_read_only_dir("/tmp/../etc", "/data").validate().is_err());
  assert!(WasmWasiPolicy::new().with_read_only_dir("/tmp", "/data/../etc").validate().is_err());
  assert!(WasmWasiPolicy::new().with_read_only_dir("/tmp/a", "/data").with_read_only_dir("/tmp/b", "data/").validate().is_err());

  let dir = TempDir::new("wasi-clamp");
  let host_str = dir.path().to_string_lossy().into_owned();
  let ceiling = WasmWasiPolicy::new().with_read_only_dir(&host_str, "/data");
  let requested = WasmWasiPolicy::new().with_read_write_dir(&host_str, "/data").with_read_write_dir(&host_str, "/unapproved");

  let clamped = requested.clamp_to(&ceiling, false, false, false, false, false, false, 0, 0, 1024, 4096);
  assert_eq!(clamped.preopened_dirs, vec![WasmWasiPreopenDir { host_path: host_str, guest_path: "/data".to_owned(), mode: WasmWasiPreopenMode::ReadOnly }]);

  let denied = requested.clamp_to(&WasmWasiPolicy::default(), false, false, false, false, false, false, 0, 0, 1024, 4096);
  assert!(denied.preopened_dirs.is_empty());
}

#[tokio::test]
async fn wasi_filesystem_component_instantiates_and_respects_preopen_dir() {
  let wat = r#"
(component
  (import "wasi:filesystem/types@0.2.0" (instance $fs_types
    (export "descriptor" (type (sub resource)))
  ))
  (alias export $fs_types "descriptor" (type $desc))
  (type $own_desc (own $desc))
  (type $preopen_entry (tuple $own_desc string))
  (import "wasi:filesystem/preopens@0.2.0" (instance $fs_preopens
    (export "get-directories" (func (result (list $preopen_entry))))
  ))
  (core module $impl
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      (local $p i32)
      (local.set $p (global.get $bump))
      (global.set $bump (i32.add (local.get $p) (local.get 3)))
      (local.get $p)
    )
    (func (export "apply") (param i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "dispose"))
  )
  (core instance $impl_inst (instantiate $impl))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))
  (func $lifted_apply (param "config" (list u8)) (result (result (error string)))
    (canon lift (core func $impl_inst "apply") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-call") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose
    (canon lift (core func $impl_inst "dispose"))
  )
  (instance $guest_inst
    (export "apply" (func $lifted_apply))
    (export "on-event" (func $lifted_on_event))
    (export "on-call" (func $lifted_on_call))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/guest@1.0.0" (instance $guest_inst))
)
"#;
  let wasm = wat::parse_str(wat).expect("parse wasi:filesystem component WAT");
  let dir = TempDir::new("wasi-preopen");
  let policy = WasmWasiPolicy::new().with_read_only_dir(dir.path().to_string_lossy().into_owned(), "/data");
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_wasi_policy(policy);
  let ctx = Context::new();
  let observer = WasmPluginObserver::new();
  let compiled = compile_bytes(&loader, "wasi-fs-plugin", wasm.clone()).await;
  let component = loader.into_component(compiled, ComponentOptions::default().with_observer(observer.clone())).unwrap();
  let fiber = ctx.components().use_component_with(component, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().unwrap();
  assert!(handle.call_service_bytes("svc", "ok", &[]).await.unwrap().is_empty());
  fiber.dispose().await.unwrap();

  let bad_policy = WasmWasiPolicy::new().with_read_only_dir(dir.path().join("does-not-exist").to_string_lossy().into_owned(), "/data");
  let bad_loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_wasi_policy(bad_policy);
  let bad_compiled = compile_bytes(&bad_loader, "wasi-fs-bad", wasm).await;
  let bad_component = bad_loader.into_component(bad_compiled, ComponentOptions::default()).unwrap();
  let bad_ctx = Context::new();
  let bad_fiber = bad_ctx.components().use_component_with(bad_component, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_ne!(bad_fiber.settle().await, FiberSnapshot::Active, "non-existent preopen host dir must fail cleanly");
  let _ = bad_fiber.dispose().await;
}

#[cfg(feature = "bridges")]
#[tokio::test]
async fn fs_rpc_chunked_write_stream_and_read_file_range_above_one_mib() {
  use cordis_fs::{Fs, MemoryFs};
  use cordis_package_wasm::bridges::{WasmFsScope, fs_rpc_service};
  use cordis_package_wasm::wire::fs::{
    ReadFileRangeRequest, ReadFileRangeResponse, WriteStreamAbortRequest, WriteStreamAbortResponse, WriteStreamChunkRequest, WriteStreamChunkResponse, WriteStreamFinishRequest,
    WriteStreamOpenRequest, WriteStreamOpenResponse,
  };
  use cordis_package_wasm::{WasmRpcCallerContext, decode_postcard};

  let fs = Fs::new();
  let _mount = fs.mount("mem:///", Arc::new(MemoryFs::new())).unwrap();
  fs.mkdir_all(url::Url::parse("mem:///sandbox/").unwrap()).await.unwrap();
  let scope = WasmFsScope::new(fs.clone(), url::Url::parse("mem:///sandbox/").unwrap()).unwrap();
  let svc = fs_rpc_service(scope);

  let caller = WasmRpcCallerContext::host();

  let total_len: usize = 4 * 1024 * 1024;
  let expected: Vec<u8> = (0..total_len).map(|i: usize| (i.wrapping_mul(31) & 0xFF) as u8).collect();

  let open_bytes = svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: "large.bin".into() }).unwrap()).await.unwrap();
  let open: WriteStreamOpenResponse = decode_postcard(&open_bytes).unwrap();

  let chunk_size = 256 * 1024;
  for chunk in expected.chunks(chunk_size) {
    let res_bytes = svc.call_with_context(&caller, "write_stream_chunk", encode_postcard(&WriteStreamChunkRequest { stream_id: open.stream_id, chunk: chunk.to_vec() }).unwrap()).await.unwrap();
    let res: WriteStreamChunkResponse = decode_postcard(&res_bytes).unwrap();
    assert_eq!(res.written as usize, chunk.len());
  }
  svc.call_with_context(&caller, "write_stream_finish", encode_postcard(&WriteStreamFinishRequest { stream_id: open.stream_id }).unwrap()).await.unwrap();

  let mut actual = Vec::with_capacity(total_len);
  let mut offset = 0u64;
  loop {
    let range_bytes = svc.call_with_context(&caller, "read_file_range", encode_postcard(&ReadFileRangeRequest { path: "large.bin".into(), offset, length: chunk_size as u32 }).unwrap()).await.unwrap();
    let range: ReadFileRangeResponse = decode_postcard(&range_bytes).unwrap();
    offset += range.data.len() as u64;
    actual.extend_from_slice(&range.data);
    if range.eof {
      break;
    }
  }
  assert_eq!(actual, expected);

  let abort_open_bytes = svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: "aborted.bin".into() }).unwrap()).await.unwrap();
  let abort_open: WriteStreamOpenResponse = decode_postcard(&abort_open_bytes).unwrap();
  svc.call_with_context(&caller, "write_stream_chunk", encode_postcard(&WriteStreamChunkRequest { stream_id: abort_open.stream_id, chunk: vec![0xAA; 4096] }).unwrap()).await.unwrap();
  let abort_bytes = svc.call_with_context(&caller, "write_stream_abort", encode_postcard(&WriteStreamAbortRequest { stream_id: abort_open.stream_id }).unwrap()).await.unwrap();
  let abort_res: WriteStreamAbortResponse = decode_postcard(&abort_bytes).unwrap();
  assert!(abort_res.aborted);
  assert!(fs.stat(url::Url::parse("mem:///sandbox/aborted.bin").unwrap()).await.is_err(), "aborted stream must not commit partial file");

  assert!(svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: "../escape.bin".into() }).unwrap()).await.is_err());
  assert!(svc.call_with_context(&caller, "read_file_range", encode_postcard(&ReadFileRangeRequest { path: "../escape.bin".into(), offset: 0, length: 64 }).unwrap()).await.is_err());

  let oversized_len = u32::try_from(caller.max_payload_bytes() + 1).unwrap();
  assert!(svc.call_with_context(&caller, "read_file_range", encode_postcard(&ReadFileRangeRequest { path: "large.bin".into(), offset: 0, length: oversized_len }).unwrap()).await.is_err());

  let mut opened = Vec::new();
  for i in 0..16 {
    let b = svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: format!("s{i}.bin") }).unwrap()).await.unwrap();
    opened.push(decode_postcard::<WriteStreamOpenResponse>(&b).unwrap().stream_id);
  }
  let over = svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: "s16.bin".into() }).unwrap()).await;
  assert!(over.is_err(), "opening more than max concurrent write streams must fail");
  for id in opened {
    let _ = svc.call_with_context(&caller, "write_stream_abort", encode_postcard(&WriteStreamAbortRequest { stream_id: id }).unwrap()).await;
  }
}

#[cfg(feature = "bridge-ssr")]
#[tokio::test]
async fn ssr_head_hooks_fan_out_concurrently_in_priority_order_and_overlap_render_fragment() {
  use cordis_package_wasm::bridges::{SsrBridge, ssr_rpc_service};
  use cordis_package_wasm::wire::services::SERVICE_SSR;
  use cordis_package_wasm::wire::services::ssr::{
    FragmentBody, HeadElement, HtmlNode, RegisterHeadHookRequest, RegisterSlotProviderRequest, RenderFragmentRequest, RenderFragmentResponse, SlotProviderSource,
  };
  use cordis_package_wasm::{WasmRpcCallerContext, decode_postcard};

  let ctx = Context::new();
  let bridge = SsrBridge::new().with_head_hook_concurrency(4);
  ctx.provide_named(SERVICE_SSR, Arc::new(ssr_rpc_service(bridge.clone()))).unwrap();

  let head_barrier = Arc::new(tokio::sync::Barrier::new(4));
  let head_calls = Arc::new(AtomicUsize::new(0));
  {
    let barrier = Arc::clone(&head_barrier);
    let calls = Arc::clone(&head_calls);
    ctx
      .provide_named(
        "sync_gate",
        Arc::new(WasmRpcService::new("sync_gate", move |method, _| {
          let barrier = Arc::clone(&barrier);
          let calls = Arc::clone(&calls);
          let method = method.to_owned();
          Box::pin(async move {
            if method == "head" {
              calls.fetch_add(1, Ordering::SeqCst);
              barrier.wait().await;
            }
            Ok(Vec::new())
          })
        })),
      )
      .unwrap();
  }

  let build_ssr_hook_plugin = |priority: i32, meta_name: &str, event_name: &str| {
    let reg_payload = encode_postcard(&RegisterHeadHookRequest { priority, event_name: event_name.to_owned() }).unwrap();
    let head_resp = encode_postcard(&vec![HeadElement::Meta { name: meta_name.to_owned(), content: format!("p{priority}") }]).unwrap();
    let reg_hex = crate::common::escape_wat_bytes(&reg_payload);
    let resp_hex = crate::common::escape_wat_bytes(&head_resp);
    let defs = format!(
      r#"
      (data (i32.const 1024) "ssr")
      (data (i32.const 1040) "register_head_hook")
      (data (i32.const 1080) "{reg_hex}")
      (data (i32.const 1400) "sync_gate")
      (data (i32.const 1420) "head")
      (data (i32.const 1500) "{resp_hex}")
      "#
    );
    let apply = format!(
      r#"(call $host_call (i32.const 1024) (i32.const 3) (i32.const 1040) (i32.const 18) (i32.const 1080) (i32.const {}) (i32.const 512))
         (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)"#,
      reg_payload.len()
    );
    let on_call = format!(
      r#"(call $host_call (i32.const 1400) (i32.const 9) (i32.const 1420) (i32.const 4) (i32.const 0) (i32.const 0) (i32.const 512))
         (i32.store (i32.const 256) (i32.const 0))
         (i32.store (i32.const 260) (i32.const 1500))
         (i32.store (i32.const 264) (i32.const {}))
         (i32.const 256)"#,
      head_resp.len()
    );
    compile_plugin(meta_name, PluginSpec { host_call: true, defs: &defs, apply: &apply, on_call: &on_call, ..PluginSpec::default() })
  };

  let caps = WasmCapabilitySet::deny_all().with_allowed_inject([SERVICE_SSR, "sync_gate"]);
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_capabilities(caps);
  let mut fibers = Vec::new();
  for (prio, name, ev) in [(40, "fourth", "h4"), (10, "first", "h1"), (30, "third", "h3"), (20, "second", "h2")] {
    let wasm = build_ssr_hook_plugin(prio, name, ev);
    let manifest = WasmPluginManifest::new(name).with_inject([SERVICE_SSR, "sync_gate"]);
    let compiled = loader.compile(WasmSource::Bytes { name: name.to_owned(), bytes: wasm }, CompileOptions { manifest: Some(manifest.clone()), ..CompileOptions::default() }).await.unwrap().unwrap();
    let comp = loader.into_component(compiled, ComponentOptions { inject: Inject::from_names([SERVICE_SSR, "sync_gate"]), manifest: Some(manifest), observer: None }).unwrap();
    let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    fibers.push(fiber);
  }

  let elements = bridge.collect_head_elements("/docs", "Title").await;
  assert_eq!(head_calls.load(Ordering::SeqCst), 4);
  let names: Vec<&str> = elements
    .iter()
    .filter_map(|el| match el {
      HeadElement::Meta { name, .. } => Some(name.as_str()),
      _ => None,
    })
    .collect();
  assert_eq!(names, vec!["first", "second", "third", "fourth"], "concurrent head hooks must preserve exact priority order");
  for f in fibers {
    f.dispose().await.unwrap();
  }

  let ctx2 = Context::new();
  let bridge2 = SsrBridge::new();
  let ssr_svc = Arc::new(ssr_rpc_service(bridge2.clone()));
  ctx2.provide_named(SERVICE_SSR, Arc::clone(&ssr_svc)).unwrap();

  let frag_barrier = Arc::new(tokio::sync::Barrier::new(2));
  {
    let barrier = Arc::clone(&frag_barrier);
    ctx2
      .provide_named(
        "frag_gate",
        Arc::new(WasmRpcService::new("frag_gate", move |_, _| {
          let barrier = Arc::clone(&barrier);
          Box::pin(async move {
            barrier.wait().await;
            Ok(Vec::new())
          })
        })),
      )
      .unwrap();
  }

  let slot_reg = encode_postcard(&RegisterSlotProviderRequest { slot_name: "hero".into(), priority: 1, source: SlotProviderSource::Event("slot_ev".into()) }).unwrap();
  let slot_resp = encode_postcard(&"rendered-hero").unwrap();
  let slot_defs = format!(
    r#"
    (data (i32.const 1024) "ssr")
    (data (i32.const 1040) "register_slot_provider")
    (data (i32.const 1080) "{}")
    (data (i32.const 1400) "frag_gate")
    (data (i32.const 1420) "go")
    (data (i32.const 1500) "{}")
    "#,
    crate::common::escape_wat_bytes(&slot_reg),
    crate::common::escape_wat_bytes(&slot_resp),
  );
  let slot_wasm = compile_plugin(
    "slot-plugin",
    PluginSpec {
      host_call: true,
      defs: &slot_defs,
      apply: &format!(
        r#"(call $host_call (i32.const 1024) (i32.const 3) (i32.const 1040) (i32.const 22) (i32.const 1080) (i32.const {}) (i32.const 512))
           (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)"#,
        slot_reg.len()
      ),
      on_call: &format!(
        r#"(call $host_call (i32.const 1400) (i32.const 9) (i32.const 1420) (i32.const 2) (i32.const 0) (i32.const 0) (i32.const 512))
           (i32.store (i32.const 256) (i32.const 0))
           (i32.store (i32.const 260) (i32.const 1500))
           (i32.store (i32.const 264) (i32.const {}))
           (i32.const 256)"#,
        slot_resp.len()
      ),
      ..PluginSpec::default()
    },
  );

  let head_reg = encode_postcard(&RegisterHeadHookRequest { priority: 1, event_name: "head_ev".into() }).unwrap();
  let head_resp = encode_postcard(&vec![HeadElement::Meta { name: "description".into(), content: "parallel".into() }]).unwrap();
  let head_defs = format!(
    r#"
    (data (i32.const 1024) "ssr")
    (data (i32.const 1040) "register_head_hook")
    (data (i32.const 1080) "{}")
    (data (i32.const 1400) "frag_gate")
    (data (i32.const 1420) "go")
    (data (i32.const 1500) "{}")
    "#,
    crate::common::escape_wat_bytes(&head_reg),
    crate::common::escape_wat_bytes(&head_resp),
  );
  let head_wasm = compile_plugin(
    "head-plugin",
    PluginSpec {
      host_call: true,
      defs: &head_defs,
      apply: &format!(
        r#"(call $host_call (i32.const 1024) (i32.const 3) (i32.const 1040) (i32.const 18) (i32.const 1080) (i32.const {}) (i32.const 512))
           (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)"#,
        head_reg.len()
      ),
      on_call: &format!(
        r#"(call $host_call (i32.const 1400) (i32.const 9) (i32.const 1420) (i32.const 2) (i32.const 0) (i32.const 0) (i32.const 512))
           (i32.store (i32.const 256) (i32.const 0))
           (i32.store (i32.const 260) (i32.const 1500))
           (i32.store (i32.const 264) (i32.const {}))
           (i32.const 256)"#,
        head_resp.len()
      ),
      ..PluginSpec::default()
    },
  );

  let caps2 = WasmCapabilitySet::deny_all().with_allowed_inject([SERVICE_SSR, "frag_gate"]);
  let loader2 = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_capabilities(caps2);
  let mut fibers2 = Vec::new();
  for (name, wasm) in [("slot-p", slot_wasm), ("head-p", head_wasm)] {
    let manifest = WasmPluginManifest::new(name).with_inject([SERVICE_SSR, "frag_gate"]);
    let compiled = loader2.compile(WasmSource::Bytes { name: name.to_owned(), bytes: wasm }, CompileOptions { manifest: Some(manifest.clone()), ..CompileOptions::default() }).await.unwrap().unwrap();
    let comp = loader2.into_component(compiled, ComponentOptions { inject: Inject::from_names([SERVICE_SSR, "frag_gate"]), manifest: Some(manifest), observer: None }).unwrap();
    let fiber = ctx2.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    fibers2.push(fiber);
  }

  let frag_req = encode_postcard(&RenderFragmentRequest { path: "/p".into(), fragment: "hero".into(), props: Vec::new() }).unwrap();
  let frag_bytes = ssr_svc.call_with_context(&WasmRpcCallerContext::host(), "render_fragment", frag_req).await.unwrap();
  let frag_resp: RenderFragmentResponse = decode_postcard(&frag_bytes).unwrap();
  assert_eq!(frag_resp.body, FragmentBody::Nodes(vec![HtmlNode::Text("rendered-hero".into())]));
  assert_eq!(frag_resp.head, vec![HeadElement::Meta { name: "description".into(), content: "parallel".into() }]);
  for f in fibers2 {
    f.dispose().await.unwrap();
  }
}
