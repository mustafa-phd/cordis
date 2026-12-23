use super::common;
use cordis_package_wasm::{WasmHostError, WasmPluginLoader, WasmTrustPolicy};
use std::sync::Arc;

#[tokio::test]
async fn compile_bytes_async_and_compile_file_async_cache_and_validate_inputs() {
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  assert_eq!(loader.cached_component_count(), 0);

  // 1. Valid bytes compile asynchronously and populate the content-addressed cache.
  let wasm_a = common::build_static_plugin_wasm(&[1, 2, 3], &[4, 5, 6]);
  let compiled_a1 = loader.compile_bytes_async("plugin-a-1", wasm_a.clone()).await.expect("valid component bytes must compile");
  assert_eq!(compiled_a1.name(), "plugin-a-1");
  assert_eq!(loader.cached_component_count(), 1);

  // Re-compiling identical bytes (under a different name or from disk) hits the cache.
  let compiled_a2 = loader.compile_bytes_async("plugin-a-2", wasm_a.clone()).await.expect("cached component bytes must succeed");
  assert_eq!(compiled_a2.name(), "plugin-a-2");
  assert_eq!(loader.cached_component_count(), 1);

  let tmp_dir = common::TempDir::new("async-cache");
  let wasm_path = tmp_dir.join("cached_plugin.wasm");
  std::fs::write(&wasm_path, &wasm_a).unwrap();

  let compiled_file = loader.compile_file_async(&wasm_path).await.expect("compile_file_async must hit cache for identical bytes");
  assert_eq!(compiled_file.name(), "cached_plugin");
  assert_eq!(loader.cached_component_count(), 1);

  // Distinct bytes add a second cache entry.
  let wasm_b = common::build_static_plugin_wasm(&[9, 8, 7], &[6, 5, 4]);
  let compiled_b = loader.compile_bytes_async("plugin-b", wasm_b).await.expect("distinct valid bytes must compile");
  assert_eq!(compiled_b.name(), "plugin-b");
  assert_eq!(loader.cached_component_count(), 2);

  // 2. Malformed bytes return a contextualized Wasmtime error without polluting the cache.
  let bad_err = loader.compile_bytes_async("malformed", b"\0asm\x0d\x00\x01\x00invalid".to_vec()).await.err().expect("malformed bytes must fail compilation");
  assert!(bad_err.is_wasmtime(), "expected Wasmtime-backed error, got: {bad_err:?}");
  assert_eq!(bad_err.plugin_name(), Some("malformed"));
  assert_eq!(bad_err.stage(), Some(cordis_package_wasm::WasmLifecycleStage::Compile));
  assert!(std::error::Error::source(&bad_err).is_some(), "expected Error::source to be Some");
  assert_eq!(loader.cached_component_count(), 2);

  // 3. Pre-compile checks on compile_file_async reject native addons, non-.wasm, and bad magic.
  let native_err = loader.compile_file_async(tmp_dir.join("bad.so")).await.err().expect("native addon must be rejected");
  assert!(matches!(native_err, WasmHostError::NativeAddonForbidden { .. }));

  let bad_ext_path = tmp_dir.join("not_wasm.bin");
  std::fs::write(&bad_ext_path, b"\0asm").unwrap();
  let bad_ext_err = loader.compile_file_async(&bad_ext_path).await.err().expect("non-.wasm extension must be rejected");
  assert!(matches!(bad_ext_err, WasmHostError::InvalidArtifact { .. }));

  let bad_magic_path = tmp_dir.join("bad_magic.wasm");
  std::fs::write(&bad_magic_path, b"not-a-wasm-binary").unwrap();
  let bad_magic_err = loader.compile_file_async(&bad_magic_path).await.err().expect("missing \\0asm magic header must be rejected");
  assert!(matches!(bad_magic_err, WasmHostError::InvalidArtifact { .. }));
}

#[tokio::test(flavor = "current_thread")]
async fn compile_file_async_offloads_jit_without_stalling_current_thread_timer() {
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
  use std::time::Duration;

  let tmp_dir = common::TempDir::new("jit-offload");

  let heavy_wasm = common::build_heavy_compile_plugin_wasm(400);
  let wasm_path = tmp_dir.join("heavy_component.wasm");
  std::fs::write(&wasm_path, &heavy_wasm).unwrap();

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let done = Arc::new(AtomicBool::new(false));
  let ticks = Arc::new(AtomicUsize::new(0));

  let done_for_timer = Arc::clone(&done);
  let ticks_for_timer = Arc::clone(&ticks);
  let timer_task = tokio::spawn(async move {
    let mut interval = tokio::time::interval(Duration::from_millis(1));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    interval.tick().await;
    while !done_for_timer.load(Ordering::Acquire) {
      interval.tick().await;
      ticks_for_timer.fetch_add(1, Ordering::Relaxed);
    }
  });

  tokio::task::yield_now().await;

  let compiled = loader.compile_file_async(&wasm_path).await.expect("heavy component must compile via spawn_blocking");
  assert_eq!(compiled.name(), "heavy_component");

  done.store(true, Ordering::Release);
  timer_task.await.unwrap();

  let observed_ticks = ticks.load(Ordering::Relaxed);
  assert!(observed_ticks >= 3, "expected 1ms current_thread timer to keep ticking during compile_file_async, observed only {observed_ticks} ticks");
}
