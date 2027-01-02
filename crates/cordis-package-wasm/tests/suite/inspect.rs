use crate::common;
use cordis_integrity::blake3_hash;
use cordis_package_wasm::{
  DetectedWasmWorld, WasmHostError, WasmPluginManifest, detect_component_world_from_exports, diff_manifest_capabilities, infer_capability_for_wit_interface, inspect_wasm_component,
};

#[test]
fn inspect_cordis_plugin_component_reflects_world_imports_exports_and_links() {
  let wasm = common::build_service_calling_plugin_wasm("kv", "get", Some(b"ok"));
  let report = inspect_wasm_component(None, &wasm, true).expect("inspect cordis plugin");
  assert_eq!(report.size_bytes, wasm.len());
  assert_eq!(report.digest, blake3_hash(&wasm));
  assert_eq!(report.world, DetectedWasmWorld::CordisPlugin);
  assert!(report.exports.iter().any(|e| e.name == "cordis:plugin/guest@1.0.0" && e.kind == "instance"));
  assert!(report.imports.iter().any(|i| i.name == "cordis:plugin/host@1.0.0" && i.kind == "instance"));
  assert!(report.inferred_capabilities.iter().any(|c| c.capability == "cordis_host_rpc_events"));
  assert_eq!(report.link_check.as_ref().map(|l| l.ok), Some(true));
}

#[test]
fn inspect_detects_wasi_worlds_and_reports_link_mismatch_without_execution() {
  let http_wasm = wat::parse_str(
    r#"(component
      (import "wasi:http/outgoing-handler@0.2.0" (instance))
      (import "wasi:keyvalue/store@0.2.0-draft2" (instance))
      (import "wasi:config/store@0.2.0-rc.1" (instance))
      (import "wasi:blobstore/blobstore@0.2.0-draft" (instance))
      (import "wasi:messaging/producer@0.2.0-draft" (instance))
      (import "wasi:filesystem/types@0.2.0" (instance))
      (import "wasi:cli/environment@0.2.0" (instance))
      (instance $h)
      (export "wasi:http/incoming-handler@0.2.0" (instance $h))
    )"#,
  )
  .expect("parse http component");
  let report = inspect_wasm_component(None, &http_wasm, false).expect("inspect http component");
  assert_eq!(report.world, DetectedWasmWorld::WasiHttpProxy);
  assert!(report.link_check.is_none());
  let caps: Vec<&str> = report.inferred_capabilities.iter().map(|c| c.capability).collect();
  for expected in ["allowed_outbound_hosts", "allowed_kv_stores", "allowed_variables", "allowed_blob_containers", "allowed_messaging_topics", "fs_root", "allowed_env"] {
    assert!(caps.contains(&expected), "expected inferred capability `{expected}` in {caps:?}");
  }

  let cli_wasm = wat::parse_str(r#"(component (instance $r) (export "wasi:cli/run@0.2.0" (instance $r)))"#).expect("parse cli component");
  assert_eq!(inspect_wasm_component(None, &cli_wasm, true).expect("inspect cli").world, DetectedWasmWorld::WasiCliCommand);

  let msg_wasm = wat::parse_str(r#"(component (instance $m) (export "wasi:messaging/incoming-handler@0.2.0-draft" (instance $m)))"#).expect("parse messaging component");
  assert_eq!(inspect_wasm_component(None, &msg_wasm, false).expect("inspect messaging").world, DetectedWasmWorld::WasiMessagingHandler);

  let bad_link_wasm = wat::parse_str(
    r#"(component
      (import "cordis:nonexistent/missing@9.9.9" (func $missing))
      (instance $g)
      (export "cordis:unknown/custom@1.0.0" (instance $g))
    )"#,
  )
  .expect("parse unlinked component");
  let bad_report = inspect_wasm_component(None, &bad_link_wasm, true).expect("inspect unlinked component");
  assert_eq!(bad_report.world, DetectedWasmWorld::Unknown);
  let link = bad_report.link_check.expect("link check requested");
  assert!(!link.ok, "unlinked import must fail instantiate_pre");
  assert!(link.error.as_deref().is_some_and(|e| e.contains("cordis:nonexistent/missing@9.9.9")), "unexpected link error: {:?}", link.error);
}

#[test]
fn inspect_rejects_core_modules_and_non_wasm_and_diffs_manifests() {
  let core_wasm = b"\0asm\x01\x00\x00\x00";
  assert!(matches!(inspect_wasm_component(None, core_wasm, false), Err(WasmHostError::UnsupportedCoreModule { .. })));
  assert!(matches!(inspect_wasm_component(None, b"not-wasm", false), Err(WasmHostError::InvalidArtifact { .. })));
  assert!(matches!(inspect_wasm_component(None, b"\0asm\x0d\x00\x01", false), Err(WasmHostError::InvalidArtifact { .. })));

  // Corrupt / truncated Component Model payloads pass header validation but must fail compilation cleanly.
  assert!(matches!(inspect_wasm_component(None, b"\0asm\x0d\x00\x01\x00\xff\xff\xff\xff", false), Err(WasmHostError::Wasmtime(_))));
  assert!(matches!(inspect_wasm_component(None, b"\0asm\x0d\x00\x01\x00\x00\x20truncated", false), Err(WasmHostError::Wasmtime(_))));
  let mut oversized_corrupt = Vec::with_capacity(1_024 * 1_024 + 16);
  oversized_corrupt.extend_from_slice(b"\0asm\x0d\x00\x01\x00\x01\xff\xff\xff\xff\x07");
  oversized_corrupt.resize(1_024 * 1_024 + 16, 0xAA);
  assert!(matches!(inspect_wasm_component(None, &oversized_corrupt, false), Err(WasmHostError::Wasmtime(_))));

  assert_eq!(infer_capability_for_wit_interface("wasi:http/outgoing-handler@0.2.3"), Some("allowed_outbound_hosts"));
  assert_eq!(infer_capability_for_wit_interface("wasi:sockets/tcp@0.2.0"), Some("allowed_outbound_hosts"));
  assert_eq!(infer_capability_for_wit_interface("wasi:keyvalue/store@0.2.0-draft2"), Some("allowed_kv_stores"));
  assert_eq!(infer_capability_for_wit_interface("wasi:config/store@0.2.0-rc.1"), Some("allowed_variables"));
  assert_eq!(infer_capability_for_wit_interface("wasi:blobstore/container@0.2.0-draft"), Some("allowed_blob_containers"));
  assert_eq!(infer_capability_for_wit_interface("wasi:messaging/producer@0.2.0-draft"), Some("allowed_messaging_topics"));
  assert_eq!(infer_capability_for_wit_interface("wasi:filesystem/preopens@0.2.0"), Some("fs_root"));
  assert_eq!(infer_capability_for_wit_interface("wasi:cli/environment@0.2.0"), Some("allowed_env"));
  assert_eq!(infer_capability_for_wit_interface("cordis:plugin/host@1.0.0"), Some("cordis_host_rpc_events"));
  assert_eq!(infer_capability_for_wit_interface("wasi:io/streams@0.2.0"), None);

  assert_eq!(detect_component_world_from_exports(["wasi:cli/run@0.2.1"]), DetectedWasmWorld::WasiCliCommand);
  assert_eq!(detect_component_world_from_exports(["wasi:http/incoming-handler@0.2.2"]), DetectedWasmWorld::WasiHttpProxy);
  assert_eq!(detect_component_world_from_exports(["wasi:messaging/incoming-handler@0.2.0-draft"]), DetectedWasmWorld::WasiMessagingHandler);
  assert_eq!(detect_component_world_from_exports(["cordis:plugin/guest@1.0.0"]), DetectedWasmWorld::CordisPlugin);
  assert_eq!(detect_component_world_from_exports(["custom:foo/bar@1.0.0"]), DetectedWasmWorld::Unknown);

  let comp = wat::parse_str(
    r#"(component
      (import "wasi:keyvalue/store@0.2.0-draft2" (instance))
      (import "wasi:cli/environment@0.2.0" (instance))
      (instance $r)
      (export "wasi:cli/run@0.2.0" (instance $r))
    )"#,
  )
  .expect("parse component");
  let report = inspect_wasm_component(None, &comp, false).expect("inspect component");
  let manifest = WasmPluginManifest::new("audit-plug").with_allowed_kv_stores(["default"]).with_allowed_outbound_hosts(["api.example.com"]);
  let diff = diff_manifest_capabilities(&report.inferred_capabilities, &manifest);
  assert_eq!(diff.manifest_name, "audit-plug");
  assert_eq!(diff.missing_capabilities, vec!["allowed_env"]);
  assert_eq!(diff.unused_capabilities, vec!["allowed_outbound_hosts"]);
}

#[test]
fn inspect_repeated_calls_reuse_cached_engine_with_identical_results() {
  let plugin_wasm = common::build_service_calling_plugin_wasm("kv", "get", Some(b"ok"));
  let first_no_link = inspect_wasm_component(None, &plugin_wasm, false).expect("first no-link");
  let first_linked = inspect_wasm_component(None, &plugin_wasm, true).expect("first linked");
  for _ in 0..8 {
    let r1 = inspect_wasm_component(None, &plugin_wasm, false).expect("repeat no-link");
    assert_eq!(r1.digest, first_no_link.digest);
    assert_eq!(r1.world, first_no_link.world);
    assert_eq!(r1.imports, first_no_link.imports);
    assert_eq!(r1.exports, first_no_link.exports);
    assert!(r1.link_check.is_none());

    let r2 = inspect_wasm_component(None, &plugin_wasm, true).expect("repeat linked");
    assert_eq!(r2.world, first_linked.world);
    assert_eq!(r2.link_check.as_ref().map(|l| l.ok), Some(true));
  }
}

#[tokio::test]
async fn multi_export_component_inspection_and_single_instance_shared_state() {
  use cordis_core::{Context, Inject};
  use cordis_package_wasm::{CompileOptions, WasmComponentWorld, WasmPluginConfig, WasmResourceLimits, detect_component_worlds_from_exports};

  // 1. detect_component_worlds_from_exports returns all exported worlds in canonical precedence order.
  assert_eq!(
    detect_component_worlds_from_exports(["wasi:cli/run@0.2.0", "cordis:plugin/guest@1.0.0", "wasi:http/incoming-handler@0.2.2"]),
    vec![DetectedWasmWorld::CordisPlugin, DetectedWasmWorld::WasiHttpProxy, DetectedWasmWorld::WasiCliCommand]
  );

  // 2. Build a real component exporting BOTH `cordis:plugin/guest@1.0.0` AND `wasi:cli/run@0.2.0`
  // backed by a single core module with shared mutable global `$counter`.
  let dual_wasm = wat::parse_str(
    r#"(component
      (core module $impl
        (memory (export "memory") 1)
        (global $counter (mut i32) (i32.const 0))
        (func (export "realloc") (param i32 i32 i32 i32) (result i32) (i32.const 1024))
        (func (export "apply") (param i32 i32) (result i32)
          (global.set $counter (i32.const 10))
          (i32.store8 (i32.const 512) (i32.const 0))
          (i32.const 512)
        )
        (func (export "on-event") (param i32 i32 i32 i32) (result i32)
          (i32.store8 (i32.const 512) (i32.const 0))
          (i32.const 512)
        )
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
          (local $v i32)
          (local.set $v (i32.add (global.get $counter) (i32.const 1)))
          (global.set $counter (local.get $v))
          (i32.store (i32.const 256) (local.get $v))
          (i32.store8 (i32.const 512) (i32.const 0))
          (i32.store (i32.const 516) (i32.const 256))
          (i32.store (i32.const 520) (i32.const 4))
          (i32.const 512)
        )
        (func (export "dispose"))
        (func (export "run") (result i32)
          (global.set $counter (i32.add (global.get $counter) (i32.const 5)))
          (i32.const 0)
        )
      )
      (core instance $i (instantiate $impl))
      (alias core export $i "memory" (core memory $memory))
      (alias core export $i "realloc" (core func $realloc))
      (alias core export $i "apply" (core func $c_apply))
      (alias core export $i "on-event" (core func $c_event))
      (alias core export $i "on-call" (core func $c_call))
      (alias core export $i "dispose" (core func $c_dispose))
      (alias core export $i "run" (core func $c_run))
      (func $f_apply (param "config" (list u8)) (result (result (error string))) (canon lift (core func $c_apply) (memory $memory) (realloc $realloc)))
      (func $f_event (param "topic" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $c_event) (memory $memory) (realloc $realloc)))
      (func $f_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $c_call) (memory $memory) (realloc $realloc)))
      (func $f_dispose (canon lift (core func $c_dispose)))
      (func $f_run (result (result)) (canon lift (core func $c_run)))
      (instance $guest
        (export "apply" (func $f_apply))
        (export "on-event" (func $f_event))
        (export "on-call" (func $f_call))
        (export "dispose" (func $f_dispose))
      )
      (instance $cli_run
        (export "run" (func $f_run))
      )
      (export "cordis:plugin/guest@1.0.0" (instance $guest))
      (export "wasi:cli/run@0.2.0" (instance $cli_run))
    )"#,
  )
  .expect("parse dual-export component");

  let report = inspect_wasm_component(None, &dual_wasm, true).expect("inspect dual-export component");
  assert_eq!(report.world, DetectedWasmWorld::CordisPlugin);
  assert_eq!(report.worlds, vec![DetectedWasmWorld::CordisPlugin, DetectedWasmWorld::WasiCliCommand]);
  assert_eq!(report.link_check.as_ref().map(|l| l.ok), Some(true));

  let loader = common::permissive_loader(WasmResourceLimits::default());
  let compiled = common::compile_bytes(&loader, "dual-export", dual_wasm, CompileOptions::default()).await.expect("compile dual-export");
  assert_eq!(compiled.world(), WasmComponentWorld::CordisPlugin);
  assert_eq!(compiled.exported_worlds(), &[WasmComponentWorld::CordisPlugin, WasmComponentWorld::WasiCliCommand]);
  assert!(compiled.exports_world(WasmComponentWorld::CordisPlugin));
  assert!(compiled.exports_world(WasmComponentWorld::WasiCliCommand));

  let ctx = Context::new();
  let (fiber, handle, _) = common::mount_compiled(&ctx, &loader, compiled, Inject::default(), None, WasmPluginConfig::default(), None).await;
  assert_eq!(handle.exported_worlds(), &[WasmComponentWorld::CordisPlugin, WasmComponentWorld::WasiCliCommand]);
  assert!(handle.exports_world(WasmComponentWorld::CordisPlugin));
  assert!(handle.exports_world(WasmComponentWorld::WasiCliCommand));

  // apply() initialized $counter = 10; on-call increments 10 -> 11.
  assert_eq!(handle.call_service("svc", "inc", Vec::new()).await.unwrap(), 11u32.to_le_bytes().to_vec());
  // wasi:cli/run runs on the SAME live instance and adds 5 (11 -> 16).
  let cli_out = handle.run_wasi_command().await.expect("run_wasi_command on dual-export succeeds");
  assert_eq!(cli_out.exit_code, 0);
  // Subsequent on-call observes 16 and increments 16 -> 17!
  assert_eq!(handle.call_service("svc", "inc", Vec::new()).await.unwrap(), 17u32.to_le_bytes().to_vec());

  fiber.dispose().await.unwrap();
}
