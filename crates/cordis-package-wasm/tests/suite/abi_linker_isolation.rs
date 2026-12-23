use cordis_package_wasm::{WasmPluginAbiVersion, WasmPluginLoader, WasmTrustPolicy};

/// Minimal valid `cordis:plugin@1.0.0` component WAT importing `host_import`
/// (either `cordis:plugin/host@1.0.0` or a mismatched legacy interface) and
/// exporting `cordis:plugin/guest@1.0.0`.
fn v1_byte_bus_component_wat(host_import: &str) -> String {
  format!(
    r#"
(component
  (import "{host_import}" (instance $host
    (export "emit" (func (param "topic" string) (param "payload" (list u8)) (result u32)))
    (export "subscribe" (func (param "topic" string) (result (result (error string)))))
  ))

  (core module $mem_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32) (local $mask i32)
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

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance (export "memory" (memory $memory))))
  ))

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
"#
  )
}

/// Legacy `cordis:plugin/lifecycle@0.2.0` component WAT that must be rejected.
fn legacy_lifecycle_component_wat(version: &str) -> String {
  format!(
    r#"
(component
  (core module $impl_mod
    (memory (export "memory") 1)
    (func (export "realloc") (param i32 i32 i32 i32) (result i32) (i32.const 4096))
    (func (export "init") (param i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )
  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))
  (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )
  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@{version}" (instance $lifecycle_inst))
)
"#
  )
}

#[tokio::test]
async fn loader_accepts_v1_byte_bus_and_rejects_legacy_or_mismatched_abis() {
  let loader = WasmPluginLoader::with_defaults().expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  // 1. Legacy 0.1.0 and 0.2.0 components MUST be rejected.
  for version in ["0.1.0", "0.2.0"] {
    let legacy = wat::parse_str(legacy_lifecycle_component_wat(version)).expect("legacy WAT");
    let err = loader.compile_bytes_async(format!("legacy-{version}"), legacy).await.err().expect("legacy component must be rejected");
    assert!(err.to_string().contains("cordis:plugin/guest@1.0.0"), "expected guest@1.0.0 requirement error for {version}, got: {err}");
  }

  // 2. Valid 1.0.0 component (imports cordis:plugin/host@1.0.0) compiles cleanly.
  let valid = wat::parse_str(v1_byte_bus_component_wat("cordis:plugin/host@1.0.0")).expect("valid 1.0.0 WAT");
  let compiled = loader.compile_bytes_async("valid-v1", valid).await.expect("valid 1.0.0 component must compile");
  assert_eq!(compiled.abi_version(), WasmPluginAbiVersion::V1_0_0);

  // 3. Mismatched 1.0.0 component importing legacy cordis:plugin/events@0.2.0 MUST be rejected.
  let mismatched = wat::parse_str(v1_byte_bus_component_wat("cordis:plugin/events@0.2.0")).expect("mismatched WAT");
  let err = loader.compile_bytes_async("mismatched-v1", mismatched).await.err().expect("component importing unknown host interface must fail pre-instantiation");
  let msg = err.to_string();
  assert!(msg.contains("cordis:plugin/events@0.2.0") || msg.contains("import") || msg.contains("ABI"), "expected clear import/ABI error, got: {msg}");
}
