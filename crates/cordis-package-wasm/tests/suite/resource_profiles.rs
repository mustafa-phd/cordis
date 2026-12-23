use crate::common;

use std::str::FromStr;
use std::sync::Arc;

use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject};
use cordis_integrity::blake3_hash;
use cordis_package_wasm::{
  WasmManifestLimits, WasmPluginConfig, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmResourceLimits, WasmResourceProfile, WasmTrapKind, WasmTrustPolicy, decode_postcard,
  encode_postcard, manifest_signing_payload,
};

/// Builds a `cordis:plugin@1.0.0` component whose `apply` runs a bounded loop of `init_iters`
/// iterations and whose `on-event` runs an infinite loop.
fn build_heavy_init_and_looping_event_wasm(init_iters: u32) -> Vec<u8> {
  let wat = format!(
    r#"
(component
  (core module $impl_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      (local $ptr i32)
      (local.set $ptr (global.get $bump))
      (global.set $bump (i32.add (local.get $ptr) (local.get 3)))
      (local.get $ptr)
    )
    (func (export "apply") (param i32 i32) (result i32)
      (local $i i32)
      (local.set $i (i32.const {init_iters}))
      (loop $work
        (local.set $i (i32.sub (local.get $i) (i32.const 1)))
        (br_if $work (i32.gt_u (local.get $i) (i32.const 0)))
      )
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (loop $spin (br $spin))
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
  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))
  {}
)
"#,
    common::GUEST_LIFTS_AND_EXPORT_WAT
  );
  wat::parse_str(&wat).expect("heavy init WAT")
}

#[test]
fn profile_presets_return_exact_resource_caps() {
  let minimal = WasmResourceLimits::from_profile(WasmResourceProfile::Minimal);
  assert_eq!(minimal, WasmResourceLimits::default());
  assert_eq!(minimal.max_memory_bytes, 16 * 1024 * 1024);
  assert_eq!(minimal.max_wasm_stack_bytes, 512 * 1024);
  assert_eq!(minimal.max_table_elements, 10_000);
  assert_eq!(minimal.max_instances, 10);
  assert_eq!(minimal.max_tables, 10);
  assert_eq!(minimal.max_memories, 2);
  assert_eq!(minimal.init_fuel, Some(10_000_000));
  assert_eq!(minimal.initial_fuel, Some(10_000_000));

  let standard = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
  assert_eq!(standard.max_memory_bytes, 64 * 1024 * 1024);
  assert_eq!(standard.max_wasm_stack_bytes, 1024 * 1024);
  assert_eq!(standard.max_table_elements, 50_000);
  assert_eq!(standard.max_instances, 32);
  assert_eq!(standard.max_tables, 32);
  assert_eq!(standard.max_memories, 4);
  assert_eq!(standard.init_fuel, Some(100_000_000));
  assert_eq!(standard.initial_fuel, Some(10_000_000));

  let polyglot = WasmResourceLimits::from_profile(WasmResourceProfile::Polyglot);
  assert_eq!(polyglot.max_memory_bytes, 256 * 1024 * 1024);
  assert_eq!(polyglot.max_wasm_stack_bytes, 2 * 1024 * 1024);
  assert_eq!(polyglot.max_table_elements, 200_000);
  assert_eq!(polyglot.max_instances, 64);
  assert_eq!(polyglot.max_tables, 64);
  assert_eq!(polyglot.max_memories, 8);
  assert_eq!(polyglot.init_fuel, Some(500_000_000));
  assert_eq!(polyglot.initial_fuel, Some(25_000_000));
}

#[test]
fn profile_parsing_display_and_serde_roundtrip() {
  for (raw, expected) in [
    ("minimal", WasmResourceProfile::Minimal),
    ("MINIMAL", WasmResourceProfile::Minimal),
    ("  Standard  ", WasmResourceProfile::Standard),
    ("polyglot", WasmResourceProfile::Polyglot),
    ("PolyGlot", WasmResourceProfile::Polyglot),
  ] {
    assert_eq!(WasmResourceProfile::parse(raw), Some(expected));
    assert_eq!(WasmResourceProfile::from_str(raw).unwrap(), expected);
    assert_eq!(expected.to_string(), expected.as_str());

    let encoded = encode_postcard(&expected).unwrap();
    let decoded: WasmResourceProfile = decode_postcard(&encoded).unwrap();
    assert_eq!(decoded, expected);
  }

  assert_eq!(WasmResourceProfile::parse(""), None);
  assert_eq!(WasmResourceProfile::parse("unlimited"), None);
  assert!(WasmResourceProfile::from_str("turbo").is_err());
}

#[test]
fn loader_with_profile_initializes_all_presets_including_polyglot_stack_and_pool() {
  for profile in [WasmResourceProfile::Minimal, WasmResourceProfile::Standard, WasmResourceProfile::Polyglot] {
    let loader = WasmPluginLoader::with_profile(profile).unwrap_or_else(|err| panic!("loader init failed for profile {profile}: {err}"));
    assert_eq!(loader.limits(), &WasmResourceLimits::from_profile(profile));
  }
}

#[tokio::test]
async fn separate_init_fuel_funds_heavy_init_while_on_event_enforces_initial_fuel() {
  let wasm = build_heavy_init_and_looping_event_wasm(20_000);

  let limits = WasmResourceLimits { init_fuel: Some(500_000), initial_fuel: Some(5_000), epoch_deadline: None, epoch_tick_interval: None, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let compiled = loader.compile_bytes_async("heavy-init", wasm.clone()).await.unwrap();
  let observer = WasmPluginObserver::new();
  let comp = loader.into_component_with_observer(compiled, Inject::empty(), Some(observer.clone()));

  let ctx = Context::new();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  let handle = observer.latest_handle().expect("active plugin must expose WasmPluginHandle");
  let event_err = handle.call_event_bytes("ping", &[]).await.expect_err("infinite loop in on-event must trap with OutOfFuel");
  assert_eq!(event_err.trap_kind(), Some(&WasmTrapKind::OutOfFuel { budget: Some(5_000) }), "expected OutOfFuel with initial_fuel budget 5_000, got: {event_err}");
  fiber.dispose().await.unwrap();

  let fallback_limits = WasmResourceLimits { init_fuel: None, initial_fuel: Some(5_000), epoch_deadline: None, epoch_tick_interval: None, ..WasmResourceLimits::default() };
  let fallback_loader = WasmPluginLoader::new(fallback_limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let compiled_fallback = fallback_loader.compile_bytes_async("heavy-init-fallback", wasm).await.unwrap();
  let fallback_comp = fallback_loader.into_component(compiled_fallback, Inject::empty());
  let fallback_ctx = Context::new();
  let fallback_fiber = fallback_ctx.components().use_component_with(fallback_comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  match fallback_fiber.settle().await {
    FiberSnapshot::Failed { reason } => {
      assert!(reason.contains("out of fuel") && reason.contains("5000"), "expected init fallback OutOfFuel with budget 5000, got: {reason}");
    }
    other => panic!("expected Failed snapshot for init fallback, got: {other:?}"),
  }
}

#[test]
fn manifest_profile_and_init_fuel_clamp_downward_and_affect_signing_payload() {
  let minimal_host = WasmPluginLoader::with_profile(WasmResourceProfile::Minimal).unwrap();
  let polyglot_host = WasmPluginLoader::with_profile(WasmResourceProfile::Polyglot).unwrap();

  let mut high_manifest = WasmPluginManifest::new("greedy-plugin").with_profile(WasmResourceProfile::Polyglot);
  high_manifest.limits = Some(WasmManifestLimits { max_memory_bytes: Some(512 * 1024 * 1024), init_fuel: Some(900_000_000), initial_fuel: Some(100_000_000), ..WasmManifestLimits::default() });
  let clamped = minimal_host.resolve_manifest_limits(&high_manifest).unwrap();
  assert_eq!(clamped.max_memory_bytes, 16 * 1024 * 1024);
  assert_eq!(clamped.init_fuel, Some(10_000_000));
  assert_eq!(clamped.initial_fuel, Some(10_000_000));
  assert_eq!(clamped.max_table_elements, 10_000);
  assert_eq!(clamped.max_instances, 10);

  let mut lower_manifest = WasmPluginManifest::new("modest-plugin").with_profile(WasmResourceProfile::Minimal);
  lower_manifest.limits = Some(WasmManifestLimits { init_fuel: Some(2_000_000), ..WasmManifestLimits::default() });
  let resolved_lower = polyglot_host.resolve_manifest_limits(&lower_manifest).unwrap();
  assert_eq!(resolved_lower.max_memory_bytes, 16 * 1024 * 1024);
  assert_eq!(resolved_lower.init_fuel, Some(2_000_000));
  assert_eq!(resolved_lower.initial_fuel, Some(10_000_000));

  let mut standard_plus = WasmPluginManifest::new("standard-plus").with_profile(WasmResourceProfile::Standard);
  standard_plus.limits = Some(WasmManifestLimits { max_memory_bytes: Some(128 * 1024 * 1024), init_fuel: Some(900_000_000), ..WasmManifestLimits::default() });
  let resolved_standard_plus = polyglot_host.resolve_manifest_limits(&standard_plus).unwrap();
  assert_eq!(resolved_standard_plus.max_memory_bytes, 128 * 1024 * 1024);
  assert_eq!(resolved_standard_plus.max_table_elements, 50_000);
  assert_eq!(resolved_standard_plus.init_fuel, Some(500_000_000));
  assert_eq!(resolved_standard_plus.initial_fuel, Some(10_000_000));

  let zero_limits = WasmManifestLimits { init_fuel: Some(0), ..WasmManifestLimits::default() };
  assert!(zero_limits.validate().is_err());

  let encoded = encode_postcard(&high_manifest).unwrap();
  let decoded: WasmPluginManifest = decode_postcard(&encoded).unwrap();
  assert_eq!(decoded, high_manifest);

  let wasm_digest = blake3_hash(b"dummy-wasm");
  let key_id = blake3_hash(b"dummy-key");
  let payload_polyglot = manifest_signing_payload(&wasm_digest, &key_id, &high_manifest);
  let mut mutated_profile = high_manifest.clone();
  mutated_profile.profile = Some(WasmResourceProfile::Standard);
  assert_ne!(payload_polyglot, manifest_signing_payload(&wasm_digest, &key_id, &mutated_profile));

  let mut mutated_init_fuel = high_manifest.clone();
  mutated_init_fuel.limits.as_mut().unwrap().init_fuel = Some(123_456);
  assert_ne!(payload_polyglot, manifest_signing_payload(&wasm_digest, &key_id, &mutated_init_fuel));
}

#[test]
fn clamp_to_uses_effective_init_fuel_for_host_fallback_and_tighter_manifest() {
  let host_fallback_limits = WasmResourceLimits { init_fuel: None, initial_fuel: Some(5_000_000), ..WasmResourceLimits::default() };
  let host_loader = WasmPluginLoader::new(host_fallback_limits.clone()).unwrap();

  let polyglot_manifest = WasmPluginManifest::new("polyglot-bypass").with_profile(WasmResourceProfile::Polyglot);
  let clamped_polyglot = host_loader.resolve_manifest_limits(&polyglot_manifest).unwrap();
  assert_eq!(clamped_polyglot.init_fuel, Some(5_000_000));
  assert_eq!(clamped_polyglot.effective_init_fuel(), Some(5_000_000));
  assert_eq!(clamped_polyglot.initial_fuel, Some(5_000_000));

  let mut explicit_override_manifest = WasmPluginManifest::new("explicit-init-fuel-bypass");
  explicit_override_manifest.limits = Some(WasmManifestLimits { init_fuel: Some(50_000_000), ..WasmManifestLimits::default() });
  let clamped_override = host_loader.resolve_manifest_limits(&explicit_override_manifest).unwrap();
  assert_eq!(clamped_override.init_fuel, Some(5_000_000));
  assert_eq!(clamped_override.effective_init_fuel(), Some(5_000_000));
  assert_eq!(clamped_override.initial_fuel, Some(5_000_000));

  let unbounded_manifest = WasmResourceLimits { init_fuel: None, initial_fuel: None, ..WasmResourceLimits::default() };
  let clamped_unbounded = unbounded_manifest.clamp_to(&host_fallback_limits);
  assert_eq!(clamped_unbounded.init_fuel, Some(5_000_000));
  assert_eq!(clamped_unbounded.effective_init_fuel(), Some(5_000_000));

  let tighter_manifest_limits = WasmResourceLimits { init_fuel: None, initial_fuel: Some(5_000_000), ..WasmResourceLimits::default() };
  let host_explicit_limits = WasmResourceLimits { init_fuel: Some(10_000_000), ..WasmResourceLimits::default() };
  let clamped_tighter = tighter_manifest_limits.clamp_to(&host_explicit_limits);
  assert_eq!(clamped_tighter.init_fuel, Some(5_000_000));
  assert_eq!(clamped_tighter.effective_init_fuel(), Some(5_000_000));
  assert_eq!(clamped_tighter.initial_fuel, Some(5_000_000));

  let unbounded_host = WasmResourceLimits { init_fuel: None, initial_fuel: None, ..WasmResourceLimits::default() };
  let clamped_both_none = unbounded_manifest.clamp_to(&unbounded_host);
  assert_eq!(clamped_both_none.init_fuel, None);
  assert_eq!(clamped_both_none.effective_init_fuel(), None);
}

#[tokio::test]
async fn heavy_init_component_traps_on_clamped_host_fallback_init_fuel() {
  let wasm = build_heavy_init_and_looping_event_wasm(20_000);
  let host_limits = WasmResourceLimits { init_fuel: None, initial_fuel: Some(5_000), epoch_deadline: None, epoch_tick_interval: None, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(host_limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  let polyglot_manifest = WasmPluginManifest::new("heavy-init-polyglot-attempt").with_profile(WasmResourceProfile::Polyglot);
  let compiled_polyglot = loader.compile_bytes_async("heavy-init-polyglot-attempt", wasm.clone()).await.unwrap();
  let comp_polyglot = loader.into_component_with_manifest(compiled_polyglot, &polyglot_manifest, None).unwrap();
  let ctx_polyglot = Context::new();
  let fiber_polyglot = ctx_polyglot.components().use_component_with(comp_polyglot, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  match fiber_polyglot.settle().await {
    FiberSnapshot::Failed { reason } => {
      assert!(reason.contains("out of fuel") && reason.contains("5000"), "expected Polyglot manifest init to trap with OutOfFuel(5000), got: {reason}");
    }
    other => panic!("expected Failed snapshot for Polyglot manifest, got: {other:?}"),
  }

  let mut override_manifest = WasmPluginManifest::new("heavy-init-override-attempt");
  override_manifest.limits = Some(WasmManifestLimits { init_fuel: Some(500_000), ..WasmManifestLimits::default() });
  let compiled_override = loader.compile_bytes_async("heavy-init-override-attempt", wasm).await.unwrap();
  let comp_override = loader.into_component_with_manifest(compiled_override, &override_manifest, None).unwrap();
  let ctx_override = Context::new();
  let fiber_override = ctx_override.components().use_component_with(comp_override, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  match fiber_override.settle().await {
    FiberSnapshot::Failed { reason } => {
      assert!(reason.contains("out of fuel") && reason.contains("5000"), "expected explicit init_fuel override to trap with OutOfFuel(5000), got: {reason}");
    }
    other => panic!("expected Failed snapshot for init_fuel override, got: {other:?}"),
  }
}

fn build_table_grow_plugin_wasm() -> Vec<u8> {
  let wat = format!(
    r#"
(component
  (core module $impl
    (memory (export "memory") 1)
    (table $tbl 1 funcref)
    (func (export "realloc") (param i32 i32 i32 i32) (result i32) (i32.const 4096))
    (func (export "apply") (param i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-call") (param i32 i32 i32 i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (local $delta i32)
      (local $prev i32)
      (local.set $delta (i32.load (local.get $payload_ptr)))
      (local.set $prev (table.grow $tbl (ref.null func) (local.get $delta)))
      (i32.store (i32.const 512) (local.get $prev))
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 512))
      (i32.store (i32.const 264) (i32.const 4))
      (i32.const 256)
    )
    (func (export "dispose"))
  )
  (core instance $impl_inst (instantiate $impl))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))
  {}
)
"#,
    common::GUEST_LIFTS_AND_EXPORT_WAT
  );
  wat::parse_str(&wat).expect("table grow WAT")
}

fn build_multi_core_instance_plugin_wasm() -> Vec<u8> {
  let wat = format!(
    r#"
(component
  (core module $helper
    (func (export "ping") (result i32) (i32.const 7))
  )
  (core module $impl
    (memory (export "memory") 1)
    (func (export "realloc") (param i32 i32 i32 i32) (result i32) (i32.const 4096))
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
  (core instance $h1 (instantiate $helper))
  (core instance $h2 (instantiate $helper))
  (core instance $h3 (instantiate $helper))
  (core instance $impl_inst (instantiate $impl))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))
  {}
)
"#,
    common::GUEST_LIFTS_AND_EXPORT_WAT
  );
  wat::parse_str(&wat).expect("multi core instance WAT")
}

#[tokio::test]
async fn wasmtime_runtime_enforces_max_table_elements_on_table_grow() {
  let wasm = build_table_grow_plugin_wasm();

  for enable_pooling_allocator in [true, false] {
    let limits = WasmResourceLimits { max_table_elements: 16, enable_pooling_allocator, ..WasmResourceLimits::default() };
    let loader = WasmPluginLoader::new(limits).expect("create loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled = loader.compile_bytes_async("table-grow-plugin", wasm.clone()).await.expect("compile table-grow component");
    let observer = WasmPluginObserver::new();
    let comp = loader.into_component_with_observer(compiled, Inject::empty(), Some(observer.clone()));

    let ctx = Context::new();
    let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    let handle = observer.latest_handle().expect("plugin handle");

    let ok_out = handle.call_service_bytes("tbl", "grow", &4u32.to_le_bytes()).await.expect("table.grow within max_table_elements must succeed");
    assert_eq!(i32::from_le_bytes(ok_out.as_slice().try_into().unwrap()), 1, "previous table size must be 1 (pooling={enable_pooling_allocator})");

    let err = handle.call_service_bytes("tbl", "grow", &32u32.to_le_bytes()).await.expect_err("table.grow exceeding max_table_elements must fail");
    assert!(err.is_wasmtime(), "expected Wasmtime trap/error on table.grow limit breach (pooling={enable_pooling_allocator}), got: {err:?}");

    fiber.dispose().await.unwrap();
  }
}

#[tokio::test]
async fn wasmtime_runtime_enforces_max_instances_on_core_component_instantiation() {
  let wasm = build_multi_core_instance_plugin_wasm();

  for enable_pooling_allocator in [true, false] {
    let tight_loader = WasmPluginLoader::new(WasmResourceLimits { max_instances: 2, enable_pooling_allocator, ..WasmResourceLimits::default() })
      .expect("create tight loader")
      .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    match tight_loader.compile_bytes_async("multi-inst-tight", wasm.clone()).await {
      Err(err) => {
        assert!(enable_pooling_allocator, "on-demand allocator should defer instance limit check to instantiation, got compile error: {err:?}");
        assert!(err.is_wasmtime(), "expected Wasmtime error, got: {err:?}");
        let msg = err.to_string();
        assert!(msg.contains("instance") && msg.contains("2"), "expected pooling allocator max_instances=2 rejection, got: {msg}");
      }
      Ok(tight_compiled) => {
        let tight_comp = tight_loader.into_component(tight_compiled, Inject::empty());
        let tight_ctx = Context::new();
        let tight_fiber = tight_ctx.components().use_component_with(tight_comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
        match tight_fiber.settle().await {
          FiberSnapshot::Failed { reason } => {
            assert!(reason.contains("instance") || reason.contains("limit"), "expected Wasmtime instance limit failure (pooling={enable_pooling_allocator}), got: {reason}");
          }
          other => panic!("expected Failed snapshot when core instances exceed max_instances=2 (pooling={enable_pooling_allocator}), got: {other:?}"),
        }
      }
    }

    let wide_loader = WasmPluginLoader::new(WasmResourceLimits { max_instances: 8, enable_pooling_allocator, ..WasmResourceLimits::default() })
      .expect("create wide loader")
      .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let wide_compiled = wide_loader.compile_bytes_async("multi-inst-wide", wasm.clone()).await.expect("compile multi-instance component");
    let wide_observer = WasmPluginObserver::new();
    let wide_comp = wide_loader.into_component_with_observer(wide_compiled, Inject::empty(), Some(wide_observer.clone()));
    let wide_ctx = Context::new();
    let wide_fiber = wide_ctx.components().use_component_with(wide_comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
    assert_eq!(wide_fiber.settle().await, FiberSnapshot::Active);
    let handle = wide_observer.latest_handle().expect("plugin handle");
    assert!(handle.call_event_bytes("ping", &[]).await.is_ok());
    wide_fiber.dispose().await.unwrap();
  }
}

#[test]
fn outbound_http_timeout_and_stream_quota_limits_defaults_and_clamping() {
  use std::collections::HashSet;

  use cordis_package_wasm::{DEFAULT_MAX_OPEN_HTTP_STREAMS, DEFAULT_MAX_OUTBOUND_HTTP_TIMEOUT_MS, WasmRpcCallerContext};

  assert_eq!(DEFAULT_MAX_OUTBOUND_HTTP_TIMEOUT_MS, 60_000);
  assert_eq!(DEFAULT_MAX_OPEN_HTTP_STREAMS, 16);

  for profile in [WasmResourceProfile::Minimal, WasmResourceProfile::Standard, WasmResourceProfile::Polyglot] {
    let limits = WasmResourceLimits::from_profile(profile);
    assert_eq!(limits.max_outbound_http_timeout_ms, DEFAULT_MAX_OUTBOUND_HTTP_TIMEOUT_MS);
    assert_eq!(limits.max_open_http_streams, DEFAULT_MAX_OPEN_HTTP_STREAMS);
  }

  let requested = WasmResourceLimits { max_outbound_http_timeout_ms: 120_000, max_open_http_streams: 64, ..WasmResourceLimits::default() };
  let ceiling = WasmResourceLimits { max_outbound_http_timeout_ms: 15_000, max_open_http_streams: 4, ..WasmResourceLimits::default() };
  let clamped = requested.clamp_to(&ceiling);
  assert_eq!(clamped.max_outbound_http_timeout_ms, 15_000);
  assert_eq!(clamped.max_open_http_streams, 4);

  let tighter_requested = WasmResourceLimits { max_outbound_http_timeout_ms: 5_000, max_open_http_streams: 2, ..WasmResourceLimits::default() };
  let kept = tighter_requested.clamp_to(&ceiling);
  assert_eq!(kept.max_outbound_http_timeout_ms, 5_000);
  assert_eq!(kept.max_open_http_streams, 2);

  let host_ctx = WasmRpcCallerContext::host();
  assert_eq!(host_ctx.max_outbound_http_timeout_ms(), DEFAULT_MAX_OUTBOUND_HTTP_TIMEOUT_MS);
  assert_eq!(host_ctx.max_open_http_streams(), DEFAULT_MAX_OPEN_HTTP_STREAMS);

  let plugin_ctx = WasmRpcCallerContext::for_plugin(42, Arc::new(HashSet::new()), &kept);
  assert_eq!(plugin_ctx.max_outbound_http_timeout_ms(), 5_000);
  assert_eq!(plugin_ctx.max_open_http_streams(), 2);
}
