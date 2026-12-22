use std::str::FromStr;
use std::sync::Arc;

use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject, blake3_hash};
use cordis_package_wasm::{
    WasmManifestLimits, WasmPluginConfig, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver,
    WasmResourceLimits, WasmResourceProfile, WasmTrapKind, WasmTrustPolicy, decode_postcard,
    encode_postcard, manifest_signing_payload,
};

/// Builds a Component Model `.wasm` binary whose `init` runs a bounded loop of `init_iters`
/// iterations (consuming ~6*N fuel) and whose `on-event` runs an infinite loop.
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
    (func (export "init") (param i32 i32) (result i32)
      (local $i i32)
      (local.set $i (i32.const {init_iters}))
      (loop $work
        (local.set $i (i32.sub (local.get $i) (i32.const 1)))
        (br_if $work (i32.gt_u (local.get $i) (i32.const 0)))
      )
      ;; Return Ok(empty list): tag=0, ptr=0, len=0 at offset 256
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (loop $spin
        (br $spin)
      )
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
"#
    );
    wat::parse_str(&wat).expect("valid heavy-init component WAT")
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
    for profile in [
        WasmResourceProfile::Minimal,
        WasmResourceProfile::Standard,
        WasmResourceProfile::Polyglot,
    ] {
        let loader = WasmPluginLoader::with_profile(profile)
            .unwrap_or_else(|err| panic!("loader init failed for profile {profile}: {err}"));
        assert_eq!(loader.limits(), &WasmResourceLimits::from_profile(profile));
    }
}

#[tokio::test]
async fn separate_init_fuel_funds_heavy_init_while_on_event_enforces_initial_fuel() {
    let wasm = build_heavy_init_and_looping_event_wasm(20_000);

    // 1. With a generous init_fuel and tight per-call initial_fuel, heavy init succeeds
    //    while on-event traps with OutOfFuel using the tighter initial_fuel budget.
    let limits = WasmResourceLimits {
        init_fuel: Some(500_000),
        initial_fuel: Some(5_000),
        epoch_deadline: None,
        epoch_tick_interval: None,
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled = loader.compile_bytes("heavy-init", &wasm).unwrap();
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
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let handle = observer
        .latest_handle()
        .expect("active plugin must expose WasmPluginHandle");
    let event_err = handle
        .call_event("ping", Vec::new())
        .await
        .expect_err("infinite loop in on-event must trap with OutOfFuel");
    assert_eq!(
        event_err.trap_kind(),
        Some(&WasmTrapKind::OutOfFuel {
            budget: Some(5_000)
        }),
        "expected OutOfFuel with initial_fuel budget 5_000, got: {event_err}"
    );
    fiber.dispose().await.unwrap();

    // 2. When init_fuel is None, instantiate_and_init falls back to initial_fuel, so the same
    //    heavy init traps with OutOfFuel under initial_fuel: Some(5_000).
    let fallback_limits = WasmResourceLimits {
        init_fuel: None,
        initial_fuel: Some(5_000),
        epoch_deadline: None,
        epoch_tick_interval: None,
        ..WasmResourceLimits::default()
    };
    let fallback_loader = WasmPluginLoader::new(fallback_limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled_fallback = fallback_loader
        .compile_bytes("heavy-init-fallback", &wasm)
        .unwrap();
    let fallback_comp = fallback_loader.into_component(compiled_fallback, Inject::empty());
    let fallback_ctx = Context::new();
    let fallback_fiber = fallback_ctx
        .components()
        .use_component_with(
            fallback_comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    let snapshot = fallback_fiber.settle().await;
    match snapshot {
        FiberSnapshot::Failed { reason } => {
            assert!(
                reason.contains("out of fuel") && reason.contains("5000"),
                "expected init fallback OutOfFuel with budget 5000, got: {reason}"
            );
        }
        other => panic!("expected Failed snapshot for init fallback, got: {other:?}"),
    }
}

#[test]
fn manifest_profile_and_init_fuel_clamp_downward_and_affect_signing_payload() {
    let minimal_host = WasmPluginLoader::with_profile(WasmResourceProfile::Minimal).unwrap();
    let polyglot_host = WasmPluginLoader::with_profile(WasmResourceProfile::Polyglot).unwrap();

    // Requesting Polyglot + higher init_fuel on a Minimal host clamps downward to Minimal without error.
    let mut high_manifest =
        WasmPluginManifest::new("greedy-plugin").with_profile(WasmResourceProfile::Polyglot);
    high_manifest.limits = Some(WasmManifestLimits {
        max_memory_bytes: Some(512 * 1024 * 1024),
        init_fuel: Some(900_000_000),
        initial_fuel: Some(100_000_000),
        ..WasmManifestLimits::default()
    });
    let clamped = minimal_host
        .resolve_manifest_limits(&high_manifest)
        .unwrap();
    assert_eq!(clamped.max_memory_bytes, 16 * 1024 * 1024);
    assert_eq!(clamped.init_fuel, Some(10_000_000));
    assert_eq!(clamped.initial_fuel, Some(10_000_000));
    assert_eq!(clamped.max_table_elements, 10_000);
    assert_eq!(clamped.max_instances, 10);

    // On a Polyglot host, requesting Minimal lowers the baseline to Minimal, and explicit
    // overrides can tighten further or raise up to the Polyglot host ceiling.
    let mut lower_manifest =
        WasmPluginManifest::new("modest-plugin").with_profile(WasmResourceProfile::Minimal);
    lower_manifest.limits = Some(WasmManifestLimits {
        init_fuel: Some(2_000_000),
        ..WasmManifestLimits::default()
    });
    let resolved_lower = polyglot_host
        .resolve_manifest_limits(&lower_manifest)
        .unwrap();
    assert_eq!(resolved_lower.max_memory_bytes, 16 * 1024 * 1024);
    assert_eq!(resolved_lower.init_fuel, Some(2_000_000));
    assert_eq!(resolved_lower.initial_fuel, Some(10_000_000));

    let mut standard_plus =
        WasmPluginManifest::new("standard-plus").with_profile(WasmResourceProfile::Standard);
    standard_plus.limits = Some(WasmManifestLimits {
        max_memory_bytes: Some(128 * 1024 * 1024),
        init_fuel: Some(900_000_000),
        ..WasmManifestLimits::default()
    });
    let resolved_standard_plus = polyglot_host
        .resolve_manifest_limits(&standard_plus)
        .unwrap();
    assert_eq!(resolved_standard_plus.max_memory_bytes, 128 * 1024 * 1024);
    assert_eq!(resolved_standard_plus.max_table_elements, 50_000);
    assert_eq!(resolved_standard_plus.init_fuel, Some(500_000_000));
    assert_eq!(resolved_standard_plus.initial_fuel, Some(10_000_000));

    // Zero init_fuel is rejected during validation.
    let zero_limits = WasmManifestLimits {
        init_fuel: Some(0),
        ..WasmManifestLimits::default()
    };
    assert!(zero_limits.validate().is_err());

    // Postcard round-trip and signing payload coverage.
    let encoded = encode_postcard(&high_manifest).unwrap();
    let decoded: WasmPluginManifest = decode_postcard(&encoded).unwrap();
    assert_eq!(decoded, high_manifest);

    let wasm_digest = blake3_hash(b"dummy-wasm");
    let key_id = blake3_hash(b"dummy-key");
    let payload_polyglot = manifest_signing_payload(&wasm_digest, &key_id, &high_manifest);
    let mut mutated_profile = high_manifest.clone();
    mutated_profile.profile = Some(WasmResourceProfile::Standard);
    assert_ne!(
        payload_polyglot,
        manifest_signing_payload(&wasm_digest, &key_id, &mutated_profile)
    );

    let mut mutated_init_fuel = high_manifest.clone();
    mutated_init_fuel.limits.as_mut().unwrap().init_fuel = Some(123_456);
    assert_ne!(
        payload_polyglot,
        manifest_signing_payload(&wasm_digest, &key_id, &mutated_init_fuel)
    );
}

#[test]
fn clamp_to_uses_effective_init_fuel_for_host_fallback_and_tighter_manifest() {
    // 1. Host with init_fuel: None and initial_fuel: Some(5_000_000) must clamp both
    //    profile: polyglot and an explicit limits.init_fuel override down to Some(5_000_000).
    let host_fallback_limits = WasmResourceLimits {
        init_fuel: None,
        initial_fuel: Some(5_000_000),
        ..WasmResourceLimits::default()
    };
    let host_loader = WasmPluginLoader::new(host_fallback_limits.clone()).unwrap();

    let polyglot_manifest =
        WasmPluginManifest::new("polyglot-bypass").with_profile(WasmResourceProfile::Polyglot);
    let clamped_polyglot = host_loader
        .resolve_manifest_limits(&polyglot_manifest)
        .unwrap();
    assert_eq!(clamped_polyglot.init_fuel, Some(5_000_000));
    assert_eq!(clamped_polyglot.effective_init_fuel(), Some(5_000_000));
    assert_eq!(clamped_polyglot.initial_fuel, Some(5_000_000));

    let mut explicit_override_manifest = WasmPluginManifest::new("explicit-init-fuel-bypass");
    explicit_override_manifest.limits = Some(WasmManifestLimits {
        init_fuel: Some(50_000_000),
        ..WasmManifestLimits::default()
    });
    let clamped_override = host_loader
        .resolve_manifest_limits(&explicit_override_manifest)
        .unwrap();
    assert_eq!(clamped_override.init_fuel, Some(5_000_000));
    assert_eq!(clamped_override.effective_init_fuel(), Some(5_000_000));
    assert_eq!(clamped_override.initial_fuel, Some(5_000_000));

    // When manifest leaves both init_fuel and initial_fuel as None, clamping against the host
    // fallback ceiling yields Some(5_000_000).
    let unbounded_manifest = WasmResourceLimits {
        init_fuel: None,
        initial_fuel: None,
        ..WasmResourceLimits::default()
    };
    let clamped_unbounded = unbounded_manifest.clamp_to(&host_fallback_limits);
    assert_eq!(clamped_unbounded.init_fuel, Some(5_000_000));
    assert_eq!(clamped_unbounded.effective_init_fuel(), Some(5_000_000));

    // 2. Manifest with init_fuel: None and tighter initial_fuel: Some(5_000_000) must stay at
    //    Some(5_000_000) under a host with init_fuel: Some(10_000_000), rather than inflating.
    let tighter_manifest_limits = WasmResourceLimits {
        init_fuel: None,
        initial_fuel: Some(5_000_000),
        ..WasmResourceLimits::default()
    };
    let host_explicit_limits = WasmResourceLimits {
        init_fuel: Some(10_000_000),
        ..WasmResourceLimits::default()
    };
    let clamped_tighter = tighter_manifest_limits.clamp_to(&host_explicit_limits);
    assert_eq!(clamped_tighter.init_fuel, Some(5_000_000));
    assert_eq!(clamped_tighter.effective_init_fuel(), Some(5_000_000));
    assert_eq!(clamped_tighter.initial_fuel, Some(5_000_000));

    // 3. When both host and manifest leave init_fuel and initial_fuel as None, init_fuel stays None.
    let unbounded_host = WasmResourceLimits {
        init_fuel: None,
        initial_fuel: None,
        ..WasmResourceLimits::default()
    };
    let clamped_both_none = unbounded_manifest.clamp_to(&unbounded_host);
    assert_eq!(clamped_both_none.init_fuel, None);
    assert_eq!(clamped_both_none.effective_init_fuel(), None);
}

#[tokio::test]
async fn heavy_init_component_traps_on_clamped_host_fallback_init_fuel() {
    let wasm = build_heavy_init_and_looping_event_wasm(20_000);
    let host_limits = WasmResourceLimits {
        init_fuel: None,
        initial_fuel: Some(5_000),
        epoch_deadline: None,
        epoch_tick_interval: None,
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(host_limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    // Case A: Manifest requests Polyglot profile (500M init_fuel) on a host capped via initial_fuel fallback.
    let polyglot_manifest = WasmPluginManifest::new("heavy-init-polyglot-attempt")
        .with_profile(WasmResourceProfile::Polyglot);
    let compiled_polyglot = loader
        .compile_bytes("heavy-init-polyglot-attempt", &wasm)
        .unwrap();
    let comp_polyglot = loader
        .into_component_with_manifest(compiled_polyglot, &polyglot_manifest, None)
        .unwrap();
    let ctx_polyglot = Context::new();
    let fiber_polyglot = ctx_polyglot
        .components()
        .use_component_with(
            comp_polyglot,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    match fiber_polyglot.settle().await {
        FiberSnapshot::Failed { reason } => {
            assert!(
                reason.contains("out of fuel") && reason.contains("5000"),
                "expected Polyglot manifest init to trap with OutOfFuel(5000), got: {reason}"
            );
        }
        other => panic!("expected Failed snapshot for Polyglot manifest, got: {other:?}"),
    }

    // Case B: Manifest requests explicit limits.init_fuel exceeding the host's initial_fuel fallback.
    let mut override_manifest = WasmPluginManifest::new("heavy-init-override-attempt");
    override_manifest.limits = Some(WasmManifestLimits {
        init_fuel: Some(500_000),
        ..WasmManifestLimits::default()
    });
    let compiled_override = loader
        .compile_bytes("heavy-init-override-attempt", &wasm)
        .unwrap();
    let comp_override = loader
        .into_component_with_manifest(compiled_override, &override_manifest, None)
        .unwrap();
    let ctx_override = Context::new();
    let fiber_override = ctx_override
        .components()
        .use_component_with(
            comp_override,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    match fiber_override.settle().await {
        FiberSnapshot::Failed { reason } => {
            assert!(
                reason.contains("out of fuel") && reason.contains("5000"),
                "expected explicit init_fuel override to trap with OutOfFuel(5000), got: {reason}"
            );
        }
        other => panic!("expected Failed snapshot for init_fuel override, got: {other:?}"),
    }
}
