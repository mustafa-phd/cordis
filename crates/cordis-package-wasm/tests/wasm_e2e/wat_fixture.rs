use std::sync::Arc;

use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject};
use cordis_package_wasm::{
    WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmTrustPolicy,
};

/// Environment-independent WAT Component Model fixture exercising `compile_file_async`,
/// `lifecycle.init`, `lifecycle.on-event`, and `lifecycle.dispose` without requiring
/// `cordis-package-sdk` or the `wasm32-wasip2` target.
#[tokio::test]
async fn e2e_wat_component_fixture_exercises_compile_file_async_init_on_event_and_dispose() {
    const WAT: &str = r#"
(component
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
    (data (i32.const 512) "wat-init-ok")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 512))
      (i32.store (i32.const 264) (i32.const 11))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (local.get $payload_ptr))
      (i32.store (i32.const 264) (local.get $payload_len))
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

  (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle_inst))
)
"#;

    let wasm_bytes = wat::parse_str(WAT).expect("valid WAT Component Model fixture");
    let tmp_dir = std::env::temp_dir().join(format!("cordis-wasm-e2e-wat-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).expect("create temp dir");
    let wasm_path = tmp_dir.join("wat_fixture.wasm");
    std::fs::write(&wasm_path, &wasm_bytes).expect("write WAT component binary");

    let loader = WasmPluginLoader::with_defaults()
        .expect("loader")
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled = loader
        .compile_file_async(&wasm_path)
        .await
        .expect("compile_file_async must compile WAT Component Model fixture");

    let observer = WasmPluginObserver::new();
    let comp =
        loader.into_component_with_observer(compiled, Inject::empty(), Some(observer.clone()));

    let ctx = Context::new();
    let fiber = ctx
        .components()
        .use_component_with(
            comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .expect("mount WAT fixture");
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let handle = observer.latest_handle().expect("plugin handle");
    assert_eq!(handle.init_output_bytes(), b"wat-init-ok");

    let echoed = handle
        .call_event("wat:echo", b"hello-component-model".to_vec())
        .await
        .expect("on-event must succeed");
    assert_eq!(echoed, b"hello-component-model");

    fiber.dispose().await.expect("dispose must succeed");
    assert!(observer.drop_tracker().all_dropped());
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
