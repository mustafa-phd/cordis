use crate::common::{self, TempDir};
use cordis_core::{Context, FiberOptions, FiberSnapshot, FiberState, Inject};
use cordis_integrity::blake3_hash;
use cordis_package_wasm::manifest::{DEFAULT_MAX_SIDECAR_MANIFEST_BYTES, load_wasm_sidecar_manifest_confined};
use cordis_package_wasm::{
  WasmArtifactSignatureBody, WasmConfigEntry, WasmConfigField, WasmConfigFieldType, WasmConfigSchema, WasmConfigValue, WasmHostError, WasmManifestLimits, WasmPluginConfig, WasmPluginLoader,
  WasmPluginManifest, WasmPluginObserver, WasmResourceLimits, WasmResourceProfile, WasmRpcService, WasmTrapKind, WasmTrustPolicy, WasmWasiPolicy, WasmWasiStdioMode, decode_postcard, encode_postcard,
  find_wasm_sidecar_manifest, load_wasm_sidecar_manifest,
};
use cordis_spec::ConfigValue;
use std::collections::HashSet;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;

use crate::common::RevTag;

#[test]
fn manifest_limits_tighten_and_clamp_to_host_ceiling_and_reject_zero() {
  let ceiling = WasmResourceLimits {
    max_memory_bytes: 16 * 1024 * 1024,
    max_table_elements: 2_000,
    max_payload_bytes: 4096,
    max_subscriptions: 16,
    max_provided_services: 4,
    max_active_timers: 8,
    min_timer_interval_ms: 50,
    initial_fuel: Some(100_000),
    dispose_fuel: Some(10_000),
    epoch_deadline: Some(5),
    ..WasmResourceLimits::default()
  };

  let tighter = WasmManifestLimits {
    max_memory_bytes: Some(4 * 1024 * 1024),
    max_table_elements: Some(500),
    max_payload_bytes: Some(256),
    max_subscriptions: Some(2),
    max_provided_services: Some(2),
    max_active_timers: Some(1),
    min_timer_interval_ms: Some(200),
    initial_fuel: Some(10_000),
    dispose_fuel: Some(1_000),
    epoch_deadline: Some(2),
    ..WasmManifestLimits::default()
  };
  let resolved = ceiling.apply_manifest_limits(&tighter).unwrap();
  assert_eq!(resolved.max_memory_bytes, 4 * 1024 * 1024);
  assert_eq!(resolved.max_table_elements, 500);
  assert_eq!(resolved.max_payload_bytes, 256);
  assert_eq!(resolved.max_subscriptions, 2);
  assert_eq!(resolved.max_provided_services, 2);
  assert_eq!(resolved.max_active_timers, 1);
  assert_eq!(resolved.min_timer_interval_ms, 200);
  assert_eq!(resolved.initial_fuel, Some(10_000));
  assert_eq!(resolved.dispose_fuel, Some(1_000));
  assert_eq!(resolved.epoch_deadline, Some(2));

  let looser = WasmManifestLimits {
    max_memory_bytes: Some(128 * 1024 * 1024),
    max_table_elements: Some(99_999),
    max_payload_bytes: Some(1024 * 1024),
    max_subscriptions: Some(1024),
    max_provided_services: Some(1024),
    max_active_timers: Some(1024),
    min_timer_interval_ms: Some(1),
    initial_fuel: Some(999_999_999),
    dispose_fuel: Some(999_999_999),
    epoch_deadline: Some(100),
    ..WasmManifestLimits::default()
  };
  let clamped = ceiling.apply_manifest_limits(&looser).unwrap();
  assert_eq!(clamped, ceiling);

  let zero_mem = WasmManifestLimits { max_memory_bytes: Some(0), ..WasmManifestLimits::default() };
  assert!(matches!(ceiling.apply_manifest_limits(&zero_mem), Err(WasmHostError::InvalidManifest(_))));

  let zero_payload = WasmManifestLimits { max_payload_bytes: Some(0), ..WasmManifestLimits::default() };
  assert!(matches!(ceiling.apply_manifest_limits(&zero_payload), Err(WasmHostError::InvalidManifest(_))));
}

#[tokio::test]
async fn sibling_plugins_have_isolated_manifest_capabilities_and_limits() {
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_inject(["svc_a", "svc_b"]).with_allowed_events(["a:ping"]);

  let ctx = Context::new();
  ctx
    .provide_named(
      "svc_a",
      Arc::new(WasmRpcService::new_sync("svc_a", |_method, payload| {
        let mut out = b"A:".to_vec();
        out.extend_from_slice(&payload);
        Ok(out)
      })),
    )
    .unwrap();
  ctx
    .provide_named(
      "svc_b",
      Arc::new(WasmRpcService::new_sync("svc_b", |_method, payload| {
        let mut out = b"B:".to_vec();
        out.extend_from_slice(&payload);
        Ok(out)
      })),
    )
    .unwrap();

  let manifest_a =
    WasmPluginManifest::new("plugin-a").with_inject(["svc_a"]).with_allowed_events(["a:ping"]).with_limits(WasmManifestLimits { max_payload_bytes: Some(64), ..WasmManifestLimits::default() });
  let manifest_b = WasmPluginManifest::new("plugin-b").with_inject(["svc_b"]);

  // Plugin A calling svc_a succeeds.
  let wasm_call_a = common::build_service_calling_plugin_wasm_with_payload("svc_a", "ping", b"hi", None);
  let compiled_a = loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: manifest_a.name.clone(), bytes: (wasm_call_a) },
      cordis_package_wasm::CompileOptions { manifest: Some(manifest_a.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let obs_a = WasmPluginObserver::new();
  let comp_a = loader.into_component(compiled_a, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest_a.clone()), observer: Some(obs_a.clone()) }).unwrap();
  let fiber_a = ctx.components().use_component_with(comp_a, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  fiber_a.settle().await;
  assert_eq!(fiber_a.state(), FiberState::Active);

  // Plugin A trying to call svc_b fails because manifest_a only declares svc_a.
  let wasm_call_b = common::build_service_calling_plugin_wasm("svc_b", "ping", None);
  let compiled_a_bad = loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: manifest_a.name.clone(), bytes: (wasm_call_b) },
      cordis_package_wasm::CompileOptions { manifest: Some(manifest_a.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let comp_a_bad = loader.into_component(compiled_a_bad, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest_a.clone()), observer: None }).unwrap();
  let fiber_a_bad = ctx.components().use_component_with(comp_a_bad, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  fiber_a_bad.settle().await;
  assert_eq!(fiber_a_bad.state(), FiberState::Failed);

  // Plugin A payload > 64 bytes is rejected by its tightened per-plugin manifest limit.
  let wasm_call_a_big = common::build_service_calling_plugin_wasm_with_payload("svc_a", "ping", &[b'x'; 80], None);
  let compiled_a_big = loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: manifest_a.name.clone(), bytes: (wasm_call_a_big) },
      cordis_package_wasm::CompileOptions { manifest: Some(manifest_a.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let comp_a_big = loader.into_component(compiled_a_big, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest_a.clone()), observer: None }).unwrap();
  let fiber_a_big = ctx.components().use_component_with(comp_a_big, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  fiber_a_big.settle().await;
  assert_eq!(fiber_a_big.state(), FiberState::Failed);

  // Plugin B with default payload limit succeeds on 80-byte payload to svc_b.
  let wasm_call_b_big = common::build_service_calling_plugin_wasm_with_payload("svc_b", "ping", &[b'x'; 80], None);
  let compiled_b_big = loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: manifest_b.name.clone(), bytes: (wasm_call_b_big) },
      cordis_package_wasm::CompileOptions { manifest: Some(manifest_b.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let comp_b_big = loader.into_component(compiled_b_big, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest_b.clone()), observer: None }).unwrap();
  let fiber_b_big = ctx.components().use_component_with(comp_b_big, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  fiber_b_big.settle().await;
  assert_eq!(fiber_b_big.state(), FiberState::Active);

  // Event isolation: Plugin A can subscribe to "a:ping", Plugin B (empty allowed_events) is denied.
  let wasm_sub_a = common::build_event_pubsub_plugin_wasm("a:ping", "svc_a");
  let comp_sub_a = loader
    .into_component(
      loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: manifest_a.name.clone(), bytes: (wasm_sub_a.clone()) },
          cordis_package_wasm::CompileOptions { manifest: Some(manifest_a.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest_a.clone()), observer: None },
    )
    .unwrap();
  let f_sub_a = ctx.components().use_component_with(comp_sub_a, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  f_sub_a.settle().await;
  assert_eq!(f_sub_a.state(), FiberState::Active);

  let comp_sub_b = loader
    .into_component(
      loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: manifest_b.name.clone(), bytes: (wasm_sub_a) },
          cordis_package_wasm::CompileOptions { manifest: Some(manifest_b.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest_b.clone()), observer: None },
    )
    .unwrap();
  let f_sub_b = ctx.components().use_component_with(comp_sub_b, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  f_sub_b.settle().await;
  assert_eq!(f_sub_b.state(), FiberState::Failed);

  let _ = fiber_a.dispose().await;
  let _ = fiber_b_big.dispose().await;
  let _ = f_sub_a.dispose().await;
}

#[tokio::test]
async fn manifest_blake3_and_signature_verifier_enforce_integrity() {
  let wasm_v1 = common::build_static_plugin_wasm(&encode_postcard(&RevTag { rev: 1 }).unwrap(), &[]);
  let wasm_v2 = common::build_static_plugin_wasm(&encode_postcard(&RevTag { rev: 2 }).unwrap(), &[]);
  let hash_v1 = blake3_hash(&wasm_v1).to_hex();
  let wrong_hash = "0".repeat(64);

  let kp = cordis_integrity::MlDsa65Keypair::generate().unwrap();
  let other_kp = cordis_integrity::MlDsa65Keypair::generate().unwrap();
  let base_manifest_v1 = WasmPluginManifest::new("signed-plugin").with_expected_blake3(hash_v1.to_uppercase());
  let sig = cordis_package_wasm::sign_wasm_artifact(kp.secret_key(), &wasm_v1, Some("signed-plugin".to_owned()), Some(&base_manifest_v1)).unwrap();
  let manifest_v1 = base_manifest_v1.with_signature(sig);

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trusted_key(kp.public_key().clone());
  let compiled_v1 = loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: manifest_v1.name.clone(), bytes: wasm_v1.clone() },
      cordis_package_wasm::CompileOptions { manifest: Some(manifest_v1.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .unwrap();

  let bad_hash_manifest = WasmPluginManifest::new("signed-plugin").with_expected_blake3(wrong_hash);
  assert!(matches!(
    loader
      .compile(
        cordis_package_wasm::WasmSource::Bytes { name: bad_hash_manifest.name.clone(), bytes: wasm_v1.clone() },
        cordis_package_wasm::CompileOptions { manifest: Some(bad_hash_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
      )
      .await
      .map(|o| o.unwrap()),
    Err(WasmHostError::DigestMismatch { .. })
  ));

  let rejecting_loader = WasmPluginLoader::with_defaults().unwrap().with_trusted_key(other_kp.public_key().clone());
  assert!(matches!(
    rejecting_loader
      .compile(
        cordis_package_wasm::WasmSource::Bytes { name: manifest_v1.name.clone(), bytes: wasm_v1.clone() },
        cordis_package_wasm::CompileOptions { manifest: Some(manifest_v1.clone()), ..cordis_package_wasm::CompileOptions::default() },
      )
      .await
      .map(|o| o.unwrap()),
    Err(WasmHostError::UntrustedKey { .. })
  ));

  let plain_loader = WasmPluginLoader::with_defaults().unwrap();
  assert!(matches!(
    plain_loader
      .compile(
        cordis_package_wasm::WasmSource::Bytes { name: manifest_v1.name.clone(), bytes: wasm_v1 },
        cordis_package_wasm::CompileOptions { manifest: Some(manifest_v1.clone()), ..cordis_package_wasm::CompileOptions::default() },
      )
      .await
      .map(|o| o.unwrap()),
    Err(WasmHostError::UntrustedKey { .. })
  ));

  assert!(matches!(
    loader
      .compile(
        cordis_package_wasm::WasmSource::Bytes { name: manifest_v1.name.clone(), bytes: wasm_v2 },
        cordis_package_wasm::CompileOptions { manifest: Some(manifest_v1.clone()), ..cordis_package_wasm::CompileOptions::default() },
      )
      .await
      .map(|o| o.unwrap()),
    Err(WasmHostError::DigestMismatch { .. })
  ));

  let ctx = Context::new();
  let comp_v1 = loader.into_component(compiled_v1, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest_v1.clone()), observer: None }).unwrap();
  let fiber = ctx.components().use_component_with(comp_v1, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  fiber.settle().await;
  assert_eq!(fiber.state(), FiberState::Active);
  let _ = fiber.dispose().await;
}

#[test]
fn manifest_postcard_roundtrip_and_default_events_are_empty() {
  let manifest = WasmPluginManifest::new("roundtrip")
    .with_inject(["logger"])
    .with_allowed_events(["app:ready"])
    .with_allowed_provides(["custom:echo"])
    .with_fs_root("data/roundtrip")
    .with_expected_blake3("a".repeat(64))
    .with_limits(WasmManifestLimits { max_memory_bytes: Some(8 * 1024 * 1024), ..WasmManifestLimits::default() });

  let encoded = encode_postcard(&manifest).expect("postcard encode manifest");
  let decoded: WasmPluginManifest = decode_postcard(&encoded).expect("postcard decode manifest");
  assert_eq!(decoded, manifest);
  assert_eq!(decoded.allowed_events, HashSet::from(["app:ready".to_owned()]));
  assert_eq!(decoded.allowed_provides, HashSet::from(["custom:echo".to_owned()]));

  let default_manifest = WasmPluginManifest::default();
  assert!(default_manifest.allowed_events.is_empty());
  assert!(default_manifest.allowed_provides.is_empty());

  // Reserved built-in host service names and __cordis_ prefix must be rejected by manifest validation.
  for reserved in [
    cordis_package_sdk::SERVICE_ENV,
    cordis_package_sdk::SERVICE_FS,
    cordis_package_sdk::SERVICE_HTTP,
    cordis_package_sdk::SERVICE_KV,
    cordis_package_sdk::SERVICE_LOGGER,
    cordis_package_sdk::SERVICE_SERVER,
    cordis_package_sdk::SERVICE_SSR,
    cordis_package_sdk::SERVICE_TIMER,
    cordis_package_sdk::SERVICE_VARIABLES,
    "__cordis_internal",
    " kv ",
  ] {
    let bad = WasmPluginManifest::new("bad").with_allowed_provides([reserved]);
    assert!(matches!(bad.validate(), Err(WasmHostError::InvalidManifest(_))), "expected reserved service {reserved:?} to fail validation");
  }
  assert!(matches!(WasmPluginManifest::new("empty").with_allowed_provides(["   "]).validate(), Err(WasmHostError::InvalidManifest(_))));
  assert!(WasmPluginManifest::new("ok").with_allowed_provides(["custom:echo"]).validate().is_ok());
}

#[test]
fn wasi_policy_validation_rejects_zero_stdio_limits_and_invalid_entries() {
  let default_policy = WasmWasiPolicy::default();
  assert_eq!(default_policy.stdio_mode, WasmWasiStdioMode::Drop);
  assert!(!default_policy.allow_stdout);
  assert!(!default_policy.allow_stderr);
  assert!(!default_policy.effective_allow_stdout());
  assert!(!default_policy.effective_allow_stderr());
  assert!(default_policy.env.is_empty());
  assert!(default_policy.args.is_empty());
  assert!(!default_policy.allow_wall_clock);
  assert!(!default_policy.allow_monotonic_clock);
  assert!(default_policy.validate().is_ok());

  let bad_policies = [
    WasmWasiPolicy::bounded_logger().with_max_stdio_line_bytes(0),
    WasmWasiPolicy::bounded_logger().with_max_stdio_buffer_bytes(0),
    WasmWasiPolicy::bounded_logger().with_max_stdio_line_bytes(1024).with_max_stdio_buffer_bytes(512),
    WasmWasiPolicy::new().with_env("   ", "val"),
    WasmWasiPolicy::new().with_env("BAD=KEY", "val"),
    WasmWasiPolicy::new().with_env("BAD\0KEY", "val"),
    WasmWasiPolicy::new().with_env("OK_KEY", "bad\0val"),
    WasmWasiPolicy::new().with_arg("bad\0arg"),
  ];
  for policy in bad_policies {
    let manifest = WasmPluginManifest::new("bad-wasi").with_wasi(policy);
    assert!(matches!(manifest.validate(), Err(WasmHostError::InvalidManifest(_))));
  }

  for limits in [
    WasmManifestLimits { max_stdio_line_bytes: Some(0), ..WasmManifestLimits::default() },
    WasmManifestLimits { max_stdio_buffer_bytes: Some(0), ..WasmManifestLimits::default() },
    WasmManifestLimits { max_stdio_line_bytes: Some(2048), max_stdio_buffer_bytes: Some(1024), ..WasmManifestLimits::default() },
  ] {
    let manifest = WasmPluginManifest::new("bad-stdio-limits").with_limits(limits);
    assert!(matches!(manifest.validate(), Err(WasmHostError::InvalidManifest(_))));
  }

  let legacy_manifest = WasmPluginManifest::new("legacy-plugin").with_inject(["logger"]);
  assert!(legacy_manifest.wasi.is_none());
  let decoded_legacy: WasmPluginManifest = decode_postcard(&encode_postcard(&legacy_manifest).unwrap()).unwrap();
  assert_eq!(decoded_legacy, legacy_manifest);

  let full_manifest = WasmPluginManifest::new("wasi-plugin").with_wasi(
    WasmWasiPolicy::bounded_logger().with_env("MODE", "prod").with_arg("--strict").with_wall_clock(true).with_monotonic_clock(true).with_max_stdio_line_bytes(512).with_max_stdio_buffer_bytes(4096),
  );
  assert!(full_manifest.validate().is_ok());
  let decoded_full: WasmPluginManifest = decode_postcard(&encode_postcard(&full_manifest).unwrap()).unwrap();
  assert_eq!(decoded_full, full_manifest);
}

#[test]
fn wasi_policy_clamps_manifest_capabilities_and_limits_to_host_ceilings() {
  let host_limits = WasmResourceLimits {
    max_stdio_line_bytes: 256,
    max_stdio_buffer_bytes: 1024,
    max_wasi_env_entries: 2,
    max_wasi_args: 2,
    wasi_allow_stdout: true,
    wasi_allow_stderr: true,
    wasi_allow_env: true,
    wasi_allow_args: true,
    wasi_allow_wall_clock: true,
    wasi_allow_monotonic_clock: false,
    ..WasmResourceLimits::default()
  };
  let host_policy = WasmWasiPolicy::bounded_logger()
    .with_env("ALLOWED_A", "host-a")
    .with_env("ALLOWED_B", "host-b")
    .with_args(["--ok", "--verbose"])
    .with_wall_clock(true)
    .with_monotonic_clock(true)
    .with_max_stdio_line_bytes(128)
    .with_max_stdio_buffer_bytes(512);

  let loader = WasmPluginLoader::new(host_limits).unwrap().with_wasi_policy(host_policy);
  assert!(loader.wasi_policy().allow_wall_clock);
  assert!(!loader.wasi_policy().allow_monotonic_clock);
  assert_eq!(loader.wasi_policy().max_stdio_line_bytes, Some(128));
  assert_eq!(loader.wasi_policy().max_stdio_buffer_bytes, Some(512));

  let escalating_manifest = WasmPluginManifest::new("escalate").with_wasi(
    WasmWasiPolicy::bounded_logger()
      .with_env("ALLOWED_A", "plugin-a")
      .with_env("FORBIDDEN_KEY", "secret")
      .with_args(["--ok", "--forbidden", "--verbose"])
      .with_wall_clock(true)
      .with_monotonic_clock(true)
      .with_max_stdio_line_bytes(8192)
      .with_max_stdio_buffer_bytes(65536),
  );
  let resolved = loader.resolve_manifest_wasi_policy(&escalating_manifest).unwrap();
  assert_eq!(resolved.stdio_mode, WasmWasiStdioMode::BoundedLogger);
  assert!(resolved.effective_allow_stdout());
  assert!(resolved.effective_allow_stderr());
  assert!(resolved.allow_wall_clock);
  assert!(!resolved.allow_monotonic_clock);
  assert_eq!(resolved.max_stdio_line_bytes, Some(128));
  assert_eq!(resolved.max_stdio_buffer_bytes, Some(512));
  assert_eq!(resolved.env.len(), 1);
  assert_eq!(resolved.env.get("ALLOWED_A").map(String::as_str), Some("plugin-a"));
  assert!(!resolved.env.contains_key("FORBIDDEN_KEY"));
  assert_eq!(resolved.args, vec!["--ok".to_owned(), "--verbose".to_owned()]);

  let drop_loader = WasmPluginLoader::with_defaults().unwrap().with_wasi_policy(WasmWasiPolicy::default());
  let wants_logs = WasmPluginManifest::new("wants-logs").with_wasi(WasmWasiPolicy::bounded_logger());
  let resolved_drop = drop_loader.resolve_manifest_wasi_policy(&wants_logs).unwrap();
  assert_eq!(resolved_drop.stdio_mode, WasmWasiStdioMode::Drop);
  assert!(!resolved_drop.effective_allow_stdout());
  assert!(!resolved_drop.effective_allow_stderr());
}

#[test]
fn wasi_policy_clamp_to_sorts_env_keys_deterministically_and_handles_edge_cases() {
  let ceiling_all = WasmWasiPolicy::bounded_logger();
  let ceiling_subset = WasmWasiPolicy::bounded_logger().with_env("delta", "allow").with_env("bravo", "allow").with_env("echo", "allow").with_env("alpha", "allow");

  let expected_filtered: Vec<String> = vec!["alpha".to_owned(), "bravo".to_owned()];

  for _ in 0..25 {
    let requested =
      WasmWasiPolicy::bounded_logger().with_env("zulu", "v-z").with_env("charlie", "v-c").with_env("echo", "v-e").with_env("alpha", "v-a").with_env("delta", "v-d").with_env("bravo", "v-b");

    let clamped_all = requested.clamp_to(&ceiling_all, true, true, true, true, true, true, 2, 0, 128, 512);
    assert!(clamped_all.env.is_empty());

    let clamped_sub = requested.clamp_to(&ceiling_subset, true, true, true, true, true, true, 2, 0, 128, 512);
    let mut keys_sub: Vec<String> = clamped_sub.env.keys().cloned().collect();
    keys_sub.sort();
    assert_eq!(keys_sub, expected_filtered);

    assert!(requested.clamp_to(&ceiling_all, true, true, false, true, true, true, 10, 0, 128, 512).env.is_empty());
    assert!(requested.clamp_to(&ceiling_all, true, true, true, true, true, true, 0, 0, 128, 512).env.is_empty());
  }
}

#[test]
fn validate_config_entries_covers_empty_root_types_strict_and_duplicates() {
  let scalar = |key: &str, value: WasmConfigValue| WasmConfigEntry { key: key.to_owned(), value, nodes: Vec::new() };
  let optional_schema = WasmConfigSchema::new()
    .with_field("name", WasmConfigFieldType::String, false)
    .with_field("count", WasmConfigFieldType::Int, false)
    .with_field("ratio", WasmConfigFieldType::Float, false)
    .with_field("amount", WasmConfigFieldType::Number, false)
    .with_field("enabled", WasmConfigFieldType::Bool, false)
    .with_field("tags", WasmConfigFieldType::Array, false)
    .with_field("meta", WasmConfigFieldType::Object, false)
    .with_field("extra", WasmConfigFieldType::Any, false);

  optional_schema.validate_config_entries("opt-plugin", &[]).expect("empty entries pass optional schema");
  let err = optional_schema.validate_config_entries("opt-plugin", &[scalar("", WasmConfigValue::Null)]).unwrap_err();
  assert!(err.to_string().contains("empty config field key"), "unexpected error: {err}");

  optional_schema
    .validate_config_entries(
      "opt-plugin",
      &[
        scalar("name", WasmConfigValue::String("cordis".to_owned())),
        scalar("count", WasmConfigValue::Int(42)),
        scalar("ratio", WasmConfigValue::Int(2)),
        scalar("amount", WasmConfigValue::Float(1.5)),
        scalar("enabled", WasmConfigValue::Bool(true)),
        scalar("tags", WasmConfigValue::Array(Vec::new())),
        WasmConfigEntry { key: "meta".to_owned(), value: WasmConfigValue::Object(vec![WasmConfigField { key: "k".to_owned(), node: 0 }]), nodes: vec![WasmConfigValue::Bool(true)] },
        scalar("extra", WasmConfigValue::Null),
        scalar("undeclared", WasmConfigValue::Bool(false)),
      ],
    )
    .expect("valid entries pass non-strict schema");

  let err = optional_schema.validate_config_entries("opt-plugin", &[scalar("", WasmConfigValue::String("scalar-root".to_owned()))]).unwrap_err();
  assert!(err.to_string().contains("empty config field key"), "unexpected error: {err}");

  let err = optional_schema.validate_config_entries("opt-plugin", &[scalar("name", WasmConfigValue::String("a".to_owned())), scalar("name", WasmConfigValue::String("b".to_owned()))]).unwrap_err();
  assert!(err.to_string().contains("duplicate config field `name`"));

  let strict_schema = WasmConfigSchema::new().with_strict(true).with_field("api_key", WasmConfigFieldType::String, true).with_field("retries", WasmConfigFieldType::Int, false);

  assert!(strict_schema.validate_config_entries("strict-plugin", &[]).is_err());
  assert!(strict_schema.validate_config_entries("strict-plugin", &[scalar("api_key", WasmConfigValue::Null)]).is_err());
  assert!(strict_schema.validate_config_entries("strict-plugin", &[scalar("api_key", WasmConfigValue::String("ok".to_owned())), scalar("unknown", WasmConfigValue::Bool(true))]).is_err());
  strict_schema
    .validate_config_entries("strict-plugin", &[scalar("api_key", WasmConfigValue::String("ok".to_owned())), scalar("retries", WasmConfigValue::Null)])
    .expect("optional null field passes strict schema");
}

#[test]
fn validate_config_entries_rejects_empty_key_object_and_enforces_full_tree_decoding() {
  let scalar = |key: &str, value: WasmConfigValue| WasmConfigEntry { key: key.to_owned(), value, nodes: Vec::new() };
  let strict_schema = WasmConfigSchema::new().with_strict(true).with_field("api_key", WasmConfigFieldType::String, true).with_field("retries", WasmConfigFieldType::Int, false).with_field(
    "nested",
    WasmConfigFieldType::Object,
    false,
  );

  // Mixing an empty-key object entry with sibling entries must fail.
  let mixed_first = [WasmConfigEntry { key: String::new(), value: WasmConfigValue::Object(Vec::new()), nodes: Vec::new() }, scalar("unknown", WasmConfigValue::Bool(true))];
  let err = strict_schema.validate_config_entries("mixed-plugin", &mixed_first).unwrap_err();
  assert!(err.to_string().contains("empty config field key"), "unexpected error: {err}");

  let mixed_second = [scalar("api_key", WasmConfigValue::String("ok".to_owned())), WasmConfigEntry { key: String::new(), value: WasmConfigValue::Object(Vec::new()), nodes: Vec::new() }];
  let err = strict_schema.validate_config_entries("mixed-plugin", &mixed_second).unwrap_err();
  assert!(err.to_string().contains("empty config field key"), "unexpected error: {err}");

  // Single empty-key object entry is rejected (no empty-key short-circuit bypassing decode_config_entries).
  let empty_key_obj = [WasmConfigEntry {
    key: String::new(),
    value: WasmConfigValue::Object(vec![WasmConfigField { key: "api_key".to_owned(), node: 0 }, WasmConfigField { key: "retries".to_owned(), node: 1 }]),
    nodes: vec![WasmConfigValue::String("secret".to_owned()), WasmConfigValue::Int(3)],
  }];
  let err = strict_schema.validate_config_entries("root-obj-plugin", &empty_key_obj).unwrap_err();
  assert!(err.to_string().contains("empty config field key"), "unexpected error: {err}");

  // Named entry with mistyped field is rejected.
  let mistyped = [scalar("api_key", WasmConfigValue::String("secret".to_owned())), scalar("retries", WasmConfigValue::String("not-an-int".to_owned()))];
  let err = strict_schema.validate_config_entries("root-obj-plugin", &mistyped).unwrap_err();
  assert!(err.to_string().contains("expected int"), "unexpected error: {err}");

  // Nested object rejects duplicate field keys, empty keys, and out-of-bounds node indices.
  let dup_nested = [
    scalar("api_key", WasmConfigValue::String("secret".to_owned())),
    WasmConfigEntry {
      key: "nested".to_owned(),
      value: WasmConfigValue::Object(vec![WasmConfigField { key: "k".to_owned(), node: 0 }, WasmConfigField { key: "k".to_owned(), node: 1 }]),
      nodes: vec![WasmConfigValue::String("a".to_owned()), WasmConfigValue::String("b".to_owned())],
    },
  ];
  let err = strict_schema.validate_config_entries("root-obj-plugin", &dup_nested).unwrap_err();
  assert!(err.to_string().contains("duplicate config field `k`"), "unexpected error: {err}");

  let empty_nested_key = [
    scalar("api_key", WasmConfigValue::String("secret".to_owned())),
    WasmConfigEntry { key: "nested".to_owned(), value: WasmConfigValue::Object(vec![WasmConfigField { key: String::new(), node: 0 }]), nodes: vec![WasmConfigValue::String("v".to_owned())] },
  ];
  let err = strict_schema.validate_config_entries("root-obj-plugin", &empty_nested_key).unwrap_err();
  assert!(err.to_string().contains("empty config field key"), "unexpected error: {err}");

  let oob_nested = [
    scalar("api_key", WasmConfigValue::String("secret".to_owned())),
    WasmConfigEntry { key: "nested".to_owned(), value: WasmConfigValue::Object(vec![WasmConfigField { key: "k".to_owned(), node: 5 }]), nodes: vec![WasmConfigValue::String("only-zero".to_owned())] },
  ];
  let err = strict_schema.validate_config_entries("root-obj-plugin", &oob_nested).unwrap_err();
  assert!(err.to_string().contains("out of bounds"), "unexpected error: {err}");
}

#[test]
fn shared_sidecar_manifest_discovery_precedence_and_error_handling() {
  let temp = TempDir::new("sidecar-helper");
  let wasm_path = temp.path().join("demo.wasm");
  std::fs::write(&wasm_path, b"\0asm\x0d\x00\x01\x00").unwrap();

  assert!(find_wasm_sidecar_manifest(&wasm_path).is_none());
  assert!(load_wasm_sidecar_manifest(&wasm_path).unwrap().is_none());

  let alt_path = temp.path().join("demo.manifest.postcard");
  let alt_manifest = WasmPluginManifest::new("from-alt").with_allowed_events(["evt.alt"]);
  std::fs::write(&alt_path, encode_postcard(&alt_manifest).unwrap()).unwrap();
  assert_eq!(find_wasm_sidecar_manifest(&wasm_path), Some(alt_path.clone()));
  let (loaded_path, loaded) = load_wasm_sidecar_manifest(&wasm_path).unwrap().unwrap();
  assert_eq!(loaded_path, alt_path);
  assert_eq!(loaded.name, "from-alt");

  let direct_path = temp.path().join("demo.wasm.postcard");
  let direct_manifest = WasmPluginManifest::new("from-direct").with_allowed_events(["evt.direct"]);
  std::fs::write(&direct_path, encode_postcard(&direct_manifest).unwrap()).unwrap();
  assert_eq!(find_wasm_sidecar_manifest(&wasm_path), Some(direct_path.clone()));
  let (loaded_path, loaded) = load_wasm_sidecar_manifest(&wasm_path).unwrap().unwrap();
  assert_eq!(loaded_path, direct_path);
  assert_eq!(loaded.name, "from-direct");

  std::fs::write(&direct_path, b"not-valid-postcard-bytes").unwrap();
  assert!(matches!(load_wasm_sidecar_manifest(&wasm_path), Err(WasmHostError::InvalidManifest(_))));

  let bad_manifest = WasmPluginManifest::new("bad-limit").with_limits(WasmManifestLimits { max_memory_bytes: Some(0), ..WasmManifestLimits::default() });
  std::fs::write(&direct_path, encode_postcard(&bad_manifest).unwrap()).unwrap();
  assert!(matches!(load_wasm_sidecar_manifest(&wasm_path), Err(WasmHostError::InvalidManifest(_))));
}

#[tokio::test]
async fn direct_embedder_into_component_with_manifest_enforces_config_schema() {
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let wasm = common::build_static_plugin_wasm(&encode_postcard(&RevTag { rev: 42 }).unwrap(), b"ok");
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("direct-schema").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();

  let manifest = WasmPluginManifest::new("direct-schema").with_config_schema(WasmConfigSchema::new().with_strict(true).with_field("token", WasmConfigFieldType::String, true).with_field(
    "retries",
    WasmConfigFieldType::Int,
    false,
  ));

  let ctx = Context::new();

  let comp_missing = loader.into_component(compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest.clone()), observer: None }).unwrap();
  let fiber_missing = ctx.components().use_component_with(comp_missing, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_ne!(fiber_missing.settle().await, FiberSnapshot::Active);

  let comp_unknown = loader.into_component(compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest.clone()), observer: None }).unwrap();
  let unknown_cfg = ConfigValue::object(vec![("token".to_owned(), ConfigValue::String("abc".to_owned())), ("extra".to_owned(), ConfigValue::Bool(true))]);
  let fiber_unknown = ctx.components().use_component_with(comp_unknown, Arc::new(WasmPluginConfig::from_value(&unknown_cfg).unwrap()), FiberOptions::default()).unwrap();
  assert_ne!(fiber_unknown.settle().await, FiberSnapshot::Active);

  let observer = WasmPluginObserver::new();
  let comp_ok =
    loader.into_component(compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest.clone()), observer: Some(observer.clone()) }).unwrap();
  let ok_cfg = ConfigValue::object(vec![("token".to_owned(), ConfigValue::String("abc".to_owned())), ("retries".to_owned(), ConfigValue::Int(3))]);
  let fiber_ok = ctx.components().use_component_with(comp_ok, Arc::new(WasmPluginConfig::from_value(&ok_cfg).unwrap()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_ok.settle().await, FiberSnapshot::Active);
  assert_eq!(observer.latest_handle().unwrap().call_service_bytes("s", "m", &[]).await.unwrap(), b"ok");
  let _ = fiber_ok.dispose().await;

  // Vec<WasmConfigEntry> payloads are decoded and validated via the same ConfigValue schema path.
  let scalar = |key: &str, value: WasmConfigValue| WasmConfigEntry { key: key.to_owned(), value, nodes: Vec::new() };
  let empty_key_obj =
    [WasmConfigEntry { key: String::new(), value: WasmConfigValue::Object(vec![WasmConfigField { key: "token".to_owned(), node: 0 }]), nodes: vec![WasmConfigValue::String("abc".to_owned())] }];
  let comp_empty_key = loader.into_component(compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest.clone()), observer: None }).unwrap();
  let f_empty_key = ctx.components().use_component_with(comp_empty_key, Arc::new(WasmPluginConfig::from_entries(&empty_key_obj).unwrap()), FiberOptions::default()).unwrap();
  assert_ne!(f_empty_key.settle().await, FiberSnapshot::Active);

  let dup_entries = [scalar("token", WasmConfigValue::String("a".to_owned())), scalar("token", WasmConfigValue::String("b".to_owned()))];
  let comp_dup = loader.into_component(compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest.clone()), observer: None }).unwrap();
  let f_dup = ctx.components().use_component_with(comp_dup, Arc::new(WasmPluginConfig::from_entries(&dup_entries).unwrap()), FiberOptions::default()).unwrap();
  assert_ne!(f_dup.settle().await, FiberSnapshot::Active);

  let bad_type_entries = [scalar("token", WasmConfigValue::String("abc".to_owned())), scalar("retries", WasmConfigValue::String("not-int".to_owned()))];
  let comp_bad_type = loader.into_component(compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest.clone()), observer: None }).unwrap();
  let f_bad_type = ctx.components().use_component_with(comp_bad_type, Arc::new(WasmPluginConfig::from_entries(&bad_type_entries).unwrap()), FiberOptions::default()).unwrap();
  assert_ne!(f_bad_type.settle().await, FiberSnapshot::Active);

  let valid_entries = [scalar("token", WasmConfigValue::String("abc".to_owned())), scalar("retries", WasmConfigValue::Int(2))];
  let obs_entries = WasmPluginObserver::new();
  let comp_entries_ok =
    loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest.clone()), observer: Some(obs_entries.clone()) }).unwrap();
  let f_entries_ok = ctx.components().use_component_with(comp_entries_ok, Arc::new(WasmPluginConfig::from_entries(&valid_entries).unwrap()), FiberOptions::default()).unwrap();
  assert_eq!(f_entries_ok.settle().await, FiberSnapshot::Active);
  assert_eq!(obs_entries.latest_handle().unwrap().call_service_bytes("s", "m", &[]).await.unwrap(), b"ok");
  let _ = f_entries_ok.dispose().await;
}

#[test]
fn valid_confined_sidecar_loads_and_returns_none_when_absent() {
  let temp = TempDir::new("confined-valid");
  let base_dir = temp.path().join("workspace");
  let nested_dir = base_dir.join("plugins");
  std::fs::create_dir_all(&nested_dir).unwrap();

  let wasm_path = nested_dir.join("demo.wasm");
  std::fs::write(&wasm_path, b"\0asm\x0d\x00\x01\x00").unwrap();

  // Absent sidecar -> Ok(None).
  assert!(load_wasm_sidecar_manifest_confined(&wasm_path, Some(&base_dir), DEFAULT_MAX_SIDECAR_MANIFEST_BYTES,).unwrap().is_none());

  // Valid `.manifest.postcard` inside base_dir.
  let alt_path = nested_dir.join("demo.manifest.postcard");
  let alt_manifest = WasmPluginManifest::new("alt-confined").with_allowed_events(["evt.alt"]);
  std::fs::write(&alt_path, encode_postcard(&alt_manifest).unwrap()).unwrap();

  let (loaded_path, loaded) = load_wasm_sidecar_manifest_confined(&wasm_path, Some(&base_dir), DEFAULT_MAX_SIDECAR_MANIFEST_BYTES).unwrap().expect("alt sidecar must load");
  assert_eq!(loaded_path, std::fs::canonicalize(&alt_path).unwrap());
  assert_eq!(loaded.name, "alt-confined");

  // Valid `.wasm.postcard` takes precedence over `.manifest.postcard`.
  let direct_path = nested_dir.join("demo.wasm.postcard");
  let direct_manifest = WasmPluginManifest::new("direct-confined").with_allowed_events(["evt.direct"]);
  std::fs::write(&direct_path, encode_postcard(&direct_manifest).unwrap()).unwrap();

  let (loaded_path, loaded) = load_wasm_sidecar_manifest_confined(&wasm_path, Some(&base_dir), DEFAULT_MAX_SIDECAR_MANIFEST_BYTES).unwrap().expect("direct sidecar must load");
  assert_eq!(loaded_path, std::fs::canonicalize(&direct_path).unwrap());
  assert_eq!(loaded.name, "direct-confined");

  // Relative wasm_path resolved against base_dir also works.
  let rel_wasm = PathBuf::from("plugins").join("demo.wasm");
  let (rel_loaded_path, rel_loaded) = load_wasm_sidecar_manifest_confined(&rel_wasm, Some(&base_dir), DEFAULT_MAX_SIDECAR_MANIFEST_BYTES).unwrap().expect("relative wasm path sidecar must load");
  assert_eq!(rel_loaded_path, std::fs::canonicalize(&direct_path).unwrap());
  assert_eq!(rel_loaded.name, "direct-confined");
}

#[cfg(unix)]
#[test]
fn confined_sidecar_rejects_symlinked_files_directories_and_dangling_symlinks() {
  use std::os::unix::fs::symlink;

  let temp = TempDir::new("confined-symlinks");
  let base_dir = temp.path().join("workspace");
  let outside_dir = temp.path().join("outside");
  std::fs::create_dir_all(&base_dir).unwrap();
  std::fs::create_dir_all(&outside_dir).unwrap();

  let in_root_target = base_dir.join("shared.postcard");
  let in_root_manifest = WasmPluginManifest::new("in-root-linked");
  std::fs::write(&in_root_target, encode_postcard(&in_root_manifest).unwrap()).unwrap();

  let outside_target = outside_dir.join("secret.postcard");
  let outside_manifest = WasmPluginManifest::new("escaped-secret");
  std::fs::write(&outside_target, encode_postcard(&outside_manifest).unwrap()).unwrap();

  // 1. Even an in-root symlinked sidecar file is rejected under CapDir O_NOFOLLOW confinement.
  let ok_wasm = base_dir.join("ok.wasm");
  std::fs::write(&ok_wasm, b"\0asm\x0d\x00\x01\x00").unwrap();
  symlink(&in_root_target, base_dir.join("ok.wasm.postcard")).unwrap();
  let err = load_wasm_sidecar_manifest_confined(&ok_wasm, Some(&base_dir), DEFAULT_MAX_SIDECAR_MANIFEST_BYTES).expect_err("in-root symlink sidecar must be rejected");
  assert!(matches!(err, WasmHostError::CapabilityDenied(_)), "expected CapabilityDenied for in-root symlink, got {err:?}");

  // 2. Symlinked subdirectory under base_dir is rejected with CapabilityDenied.
  let real_sub = base_dir.join("real-sub");
  std::fs::create_dir_all(&real_sub).unwrap();
  std::fs::write(real_sub.join("sub.wasm"), b"\0asm\x0d\x00\x01\x00").unwrap();
  std::fs::write(real_sub.join("sub.wasm.postcard"), encode_postcard(&WasmPluginManifest::new("sub-plugin")).unwrap()).unwrap();
  let linked_sub = base_dir.join("linked-sub");
  symlink(&real_sub, &linked_sub).unwrap();
  let err = load_wasm_sidecar_manifest_confined(&linked_sub.join("sub.wasm"), Some(&base_dir), DEFAULT_MAX_SIDECAR_MANIFEST_BYTES).expect_err("symlinked directory under base_dir must be rejected");
  assert!(matches!(err, WasmHostError::CapabilityDenied(_)), "expected CapabilityDenied for symlinked directory, got {err:?}");

  // 3. Symlinked base_dir itself is rejected with CapabilityDenied.
  let linked_base = temp.path().join("linked-workspace");
  symlink(&base_dir, &linked_base).unwrap();
  let err = load_wasm_sidecar_manifest_confined(&linked_base.join("real-sub/sub.wasm"), Some(&linked_base), DEFAULT_MAX_SIDECAR_MANIFEST_BYTES).expect_err("symlinked base_dir must be rejected");
  assert!(matches!(err, WasmHostError::CapabilityDenied(_)), "expected CapabilityDenied for symlinked base_dir, got {err:?}");

  // 4. Escaping symlink at `.wasm.postcard` fails with CapabilityDenied.
  let esc_direct_wasm = base_dir.join("esc-direct.wasm");
  std::fs::write(&esc_direct_wasm, b"\0asm\x0d\x00\x01\x00").unwrap();
  symlink(&outside_target, base_dir.join("esc-direct.wasm.postcard")).unwrap();
  let err = load_wasm_sidecar_manifest_confined(&esc_direct_wasm, Some(&base_dir), DEFAULT_MAX_SIDECAR_MANIFEST_BYTES).expect_err("escaping .wasm.postcard symlink must be rejected");
  assert!(matches!(err, WasmHostError::CapabilityDenied(_)), "expected CapabilityDenied, got {err:?}");

  // 5. Escaping symlink at `.manifest.postcard` fails with CapabilityDenied.
  let esc_alt_wasm = base_dir.join("esc-alt.wasm");
  std::fs::write(&esc_alt_wasm, b"\0asm\x0d\x00\x01\x00").unwrap();
  symlink(&outside_target, base_dir.join("esc-alt.manifest.postcard")).unwrap();
  let err = load_wasm_sidecar_manifest_confined(&esc_alt_wasm, Some(&base_dir), DEFAULT_MAX_SIDECAR_MANIFEST_BYTES).expect_err("escaping .manifest.postcard symlink must be rejected");
  assert!(matches!(err, WasmHostError::CapabilityDenied(_)), "expected CapabilityDenied, got {err:?}");

  // 6. Dangling symlink at `.wasm.postcard` fails closed (NOT Ok(None)).
  let dangling_wasm = base_dir.join("dangling.wasm");
  std::fs::write(&dangling_wasm, b"\0asm\x0d\x00\x01\x00").unwrap();
  symlink(outside_dir.join("does-not-exist.postcard"), base_dir.join("dangling.wasm.postcard")).unwrap();
  let err = load_wasm_sidecar_manifest_confined(&dangling_wasm, Some(&base_dir), DEFAULT_MAX_SIDECAR_MANIFEST_BYTES).expect_err("dangling .wasm.postcard symlink must fail closed");
  assert!(matches!(err, WasmHostError::CapabilityDenied(_)), "expected CapabilityDenied for dangling symlink, got {err:?}");

  // Unconfined loader also fails closed on a dangling symlink instead of returning Ok(None).
  let unconfined_err = load_wasm_sidecar_manifest(&dangling_wasm).expect_err("unconfined loader must fail closed on dangling symlink");
  assert!(matches!(unconfined_err, WasmHostError::InvalidManifest(_)), "expected InvalidManifest for unconfined dangling symlink, got {unconfined_err:?}");
}

#[test]
fn oversized_sidecar_is_rejected_for_confined_and_unconfined_loaders() {
  let temp = TempDir::new("oversized");
  let base_dir = temp.path().join("workspace");
  std::fs::create_dir_all(&base_dir).unwrap();

  let wasm_path = base_dir.join("big.wasm");
  std::fs::write(&wasm_path, b"\0asm\x0d\x00\x01\x00").unwrap();

  // Custom tight cap: 64 bytes max, 65-byte sidecar rejected with FileTooLarge.
  let sidecar_path = base_dir.join("big.wasm.postcard");
  std::fs::write(&sidecar_path, vec![0xAA; 65]).unwrap();
  let err = load_wasm_sidecar_manifest_confined(&wasm_path, Some(&base_dir), 64).expect_err("sidecar larger than custom max_bytes must be rejected");
  assert!(matches!(err, WasmHostError::FileTooLarge { actual_bytes: 65, max_bytes: 64, .. }), "expected FileTooLarge(65 > 64), got {err:?}");

  // Default cap: DEFAULT_MAX_SIDECAR_MANIFEST_BYTES + 1 rejected by both APIs.
  let oversized_len = DEFAULT_MAX_SIDECAR_MANIFEST_BYTES + 1;
  std::fs::write(&sidecar_path, vec![0xBB; oversized_len]).unwrap();

  let confined_err =
    load_wasm_sidecar_manifest_confined(&wasm_path, Some(&base_dir), DEFAULT_MAX_SIDECAR_MANIFEST_BYTES).expect_err("sidecar exceeding DEFAULT_MAX_SIDECAR_MANIFEST_BYTES must be rejected");
  assert!(
    matches!(
        confined_err,
        WasmHostError::FileTooLarge {
            actual_bytes,
            max_bytes,
            ..
        } if actual_bytes == oversized_len as u64 && max_bytes == DEFAULT_MAX_SIDECAR_MANIFEST_BYTES
    ),
    "expected FileTooLarge for confined loader, got {confined_err:?}"
  );

  let unconfined_err = load_wasm_sidecar_manifest(&wasm_path).expect_err("unconfined loader must enforce DEFAULT_MAX_SIDECAR_MANIFEST_BYTES");
  assert!(
    matches!(
        unconfined_err,
        WasmHostError::FileTooLarge {
            actual_bytes,
            max_bytes,
            ..
        } if actual_bytes == oversized_len as u64 && max_bytes == DEFAULT_MAX_SIDECAR_MANIFEST_BYTES
    ),
    "expected FileTooLarge for unconfined loader, got {unconfined_err:?}"
  );
}

#[test]
fn non_regular_file_directory_at_sidecar_path_is_rejected() {
  let temp = TempDir::new("non-regular");
  let base_dir = temp.path().join("workspace");
  std::fs::create_dir_all(&base_dir).unwrap();

  // Directory at `.wasm.postcard`.
  let wasm_direct = base_dir.join("dir-direct.wasm");
  std::fs::write(&wasm_direct, b"\0asm\x0d\x00\x01\x00").unwrap();
  std::fs::create_dir_all(base_dir.join("dir-direct.wasm.postcard")).unwrap();

  let err = load_wasm_sidecar_manifest_confined(&wasm_direct, Some(&base_dir), DEFAULT_MAX_SIDECAR_MANIFEST_BYTES).expect_err("directory at .wasm.postcard must be rejected");
  assert!(matches!(err, WasmHostError::InvalidManifest(ref msg) if msg.contains("regular file")), "expected InvalidManifest mentioning regular file, got {err:?}");

  let unconfined_err = load_wasm_sidecar_manifest(&wasm_direct).expect_err("unconfined loader must reject directory at .wasm.postcard");
  assert!(matches!(unconfined_err, WasmHostError::InvalidManifest(ref msg) if msg.contains("regular file")), "expected InvalidManifest mentioning regular file, got {unconfined_err:?}");

  // Directory at `.manifest.postcard`.
  let wasm_alt = base_dir.join("dir-alt.wasm");
  std::fs::write(&wasm_alt, b"\0asm\x0d\x00\x01\x00").unwrap();
  std::fs::create_dir_all(base_dir.join("dir-alt.manifest.postcard")).unwrap();

  let err = load_wasm_sidecar_manifest_confined(&wasm_alt, Some(&base_dir), DEFAULT_MAX_SIDECAR_MANIFEST_BYTES).expect_err("directory at .manifest.postcard must be rejected");
  assert!(matches!(err, WasmHostError::InvalidManifest(ref msg) if msg.contains("regular file")), "expected InvalidManifest mentioning regular file, got {err:?}");
}

#[cfg(unix)]
#[test]
fn read_regular_file_bounded_io_allows_parent_symlinks_and_rejects_leaf_symlinks() {
  use cordis_package_wasm::manifest::read_regular_file_bounded_io;
  use std::os::unix::fs::symlink;

  let temp = TempDir::new("bounded-io-symlinks");
  let real_dir = temp.path().join("real");
  let outside_dir = temp.path().join("outside");
  std::fs::create_dir_all(&real_dir).unwrap();
  std::fs::create_dir_all(&outside_dir).unwrap();

  let secret = outside_dir.join("secret.wasm");
  std::fs::write(&secret, b"\0asm\x0d\x00\x01\x00").unwrap();

  // Leaf symlink rejected.
  let leaf_link = real_dir.join("leaf.wasm");
  symlink(&secret, &leaf_link).unwrap();
  assert!(read_regular_file_bounded_io(&leaf_link, 1024).is_err());

  // Parent-directory symlink succeeds (matching macOS /tmp and /var OS ancestors).
  let parent_link = temp.path().join("sym_parent");
  symlink(&outside_dir, &parent_link).unwrap();
  assert_eq!(read_regular_file_bounded_io(&parent_link.join("secret.wasm"), 1024).unwrap(), b"\0asm\x0d\x00\x01\x00");

  // Parent traversal (`..`) resolves in unconfined reads, while paths ending in `.` or `..` fail.
  assert_eq!(read_regular_file_bounded_io(&real_dir.join("..").join("outside").join("secret.wasm"), 1024).unwrap(), b"\0asm\x0d\x00\x01\x00");
  assert!(read_regular_file_bounded_io(&outside_dir.join("."), 1024).is_err());
  assert!(read_regular_file_bounded_io(&outside_dir.join(".."), 1024).is_err());
}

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
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("heavy-init").into(), bytes: (wasm.clone()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let observer = WasmPluginObserver::new();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::empty(), manifest: None, observer: Some(observer.clone()) }).unwrap();

  let ctx = Context::new();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  let handle = observer.latest_handle().expect("active plugin must expose WasmPluginHandle");
  let event_err = handle.call_event_bytes("ping", &[]).await.expect_err("infinite loop in on-event must trap with OutOfFuel");
  assert_eq!(event_err.trap_kind(), Some(&WasmTrapKind::OutOfFuel { budget: Some(5_000) }), "expected OutOfFuel with initial_fuel budget 5_000, got: {event_err}");
  fiber.dispose().await.unwrap();

  let fallback_limits = WasmResourceLimits { init_fuel: None, initial_fuel: Some(5_000), epoch_deadline: None, epoch_tick_interval: None, ..WasmResourceLimits::default() };
  let fallback_loader = WasmPluginLoader::new(fallback_limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let compiled_fallback = fallback_loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("heavy-init-fallback").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let fallback_comp = fallback_loader.into_component(compiled_fallback, cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() }).unwrap();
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

  let digest_polyglot = cordis_package_wasm::manifest_canonical_digest(&high_manifest);
  let mut mutated_profile = high_manifest.clone();
  mutated_profile.profile = Some(WasmResourceProfile::Standard);
  assert_ne!(digest_polyglot, cordis_package_wasm::manifest_canonical_digest(&mutated_profile));

  let mut mutated_init_fuel = high_manifest.clone();
  mutated_init_fuel.limits.as_mut().unwrap().init_fuel = Some(123_456);
  assert_ne!(digest_polyglot, cordis_package_wasm::manifest_canonical_digest(&mutated_init_fuel));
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
  let compiled_polyglot = loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("heavy-init-polyglot-attempt").into(), bytes: (wasm.clone()) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let comp_polyglot =
    loader.into_component(compiled_polyglot, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(polyglot_manifest.clone()), observer: None }).unwrap();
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
  let compiled_override = loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("heavy-init-override-attempt").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let comp_override =
    loader.into_component(compiled_override, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(override_manifest.clone()), observer: None }).unwrap();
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
    let compiled = loader
      .compile(cordis_package_wasm::WasmSource::Bytes { name: ("table-grow-plugin").into(), bytes: (wasm.clone()) }, cordis_package_wasm::CompileOptions::default())
      .await
      .map(|o| o.unwrap())
      .expect("compile table-grow component");
    let observer = WasmPluginObserver::new();
    let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::empty(), manifest: None, observer: Some(observer.clone()) }).unwrap();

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
    match tight_loader
      .compile(cordis_package_wasm::WasmSource::Bytes { name: ("multi-inst-tight").into(), bytes: (wasm.clone()) }, cordis_package_wasm::CompileOptions::default())
      .await
      .map(|o| o.unwrap())
    {
      Err(err) => {
        assert!(enable_pooling_allocator, "on-demand allocator should defer instance limit check to instantiation, got compile error: {err:?}");
        assert!(err.is_wasmtime(), "expected Wasmtime error, got: {err:?}");
        let msg = err.to_string();
        assert!(msg.contains("instance") && msg.contains("2"), "expected pooling allocator max_instances=2 rejection, got: {msg}");
      }
      Ok(tight_compiled) => {
        let tight_comp = tight_loader.into_component(tight_compiled, cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() }).unwrap();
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
    let wide_compiled = wide_loader
      .compile(cordis_package_wasm::WasmSource::Bytes { name: ("multi-inst-wide").into(), bytes: (wasm.clone()) }, cordis_package_wasm::CompileOptions::default())
      .await
      .map(|o| o.unwrap())
      .expect("compile multi-instance component");
    let wide_observer = WasmPluginObserver::new();
    let wide_comp = wide_loader.into_component(wide_compiled, cordis_package_wasm::ComponentOptions { inject: Inject::empty(), manifest: None, observer: Some(wide_observer.clone()) }).unwrap();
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

#[test]
fn polyglot_profile_raises_max_wasm_module_bytes_to_64_mib_while_keeping_minimal_and_standard_at_32_mib() {
  let minimal = WasmResourceLimits::from_profile(WasmResourceProfile::Minimal);
  let standard = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
  let polyglot = WasmResourceLimits::from_profile(WasmResourceProfile::Polyglot);

  assert_eq!(minimal.max_wasm_module_bytes, 32 * 1024 * 1024);
  assert_eq!(standard.max_wasm_module_bytes, 32 * 1024 * 1024);
  assert_eq!(polyglot.max_wasm_module_bytes, 64 * 1024 * 1024);

  // Loader initialized with Polyglot profile exposes the 64 MiB module ceiling.
  let polyglot_loader = WasmPluginLoader::with_profile(WasmResourceProfile::Polyglot).expect("polyglot loader initializes");
  assert_eq!(polyglot_loader.limits().max_wasm_module_bytes, 64 * 1024 * 1024);

  // Clamping a Polyglot request against a Minimal host ceiling keeps the host's 32 MiB cap.
  let clamped = polyglot.clamp_to(&minimal);
  assert_eq!(clamped.max_wasm_module_bytes, 32 * 1024 * 1024);
}

#[test]
fn prewarm_and_min_idle_defaults_validation_and_clamping() {
  // 1. All built-in profiles default to prewarm_instances = 1 and min_idle_instances = 1.
  assert_eq!(WasmResourceLimits::default().prewarm_instances, 1);
  assert_eq!(WasmResourceLimits::default().min_idle_instances, 1);
  for profile in [WasmResourceProfile::Minimal, WasmResourceProfile::Standard, WasmResourceProfile::Polyglot] {
    let limits = WasmResourceLimits::from_profile(profile);
    assert_eq!(limits.prewarm_instances, 1);
    assert_eq!(limits.min_idle_instances, 1);
  }

  // 2. Manifest validation rejects zero and values exceeding manifest max_concurrent_instances.
  for bad in [
    WasmManifestLimits { prewarm_instances: Some(0), ..WasmManifestLimits::default() },
    WasmManifestLimits { min_idle_instances: Some(0), ..WasmManifestLimits::default() },
    WasmManifestLimits { max_concurrent_instances: Some(2), prewarm_instances: Some(3), ..WasmManifestLimits::default() },
    WasmManifestLimits { max_concurrent_instances: Some(2), min_idle_instances: Some(3), ..WasmManifestLimits::default() },
  ] {
    assert!(matches!(bad.validate(), Err(WasmHostError::InvalidManifest(_))), "expected invalid manifest for {bad:?}");
  }

  // 3. Manifest overrides tighten within host ceilings and clamp strictly to ceilings and max_concurrent_instances.
  let host_ceiling = WasmResourceLimits { max_concurrent_instances: 4, prewarm_instances: 3, min_idle_instances: 2, ..WasmResourceLimits::default() };

  let tighter = WasmManifestLimits { max_concurrent_instances: Some(3), prewarm_instances: Some(2), min_idle_instances: Some(1), ..WasmManifestLimits::default() };
  let resolved = host_ceiling.apply_manifest_limits(&tighter).unwrap();
  assert_eq!(resolved.max_concurrent_instances, 3);
  assert_eq!(resolved.prewarm_instances, 2);
  assert_eq!(resolved.min_idle_instances, 1);

  // Oversized manifest overrides clamp strictly to host ceilings.
  let oversized = WasmManifestLimits { prewarm_instances: Some(16), min_idle_instances: Some(16), ..WasmManifestLimits::default() };
  let clamped = host_ceiling.apply_manifest_limits(&oversized).unwrap();
  assert_eq!(clamped.max_concurrent_instances, 4);
  assert_eq!(clamped.prewarm_instances, 3);
  assert_eq!(clamped.min_idle_instances, 2);

  // Lowering max_concurrent_instances via manifest also clamps prewarm_instances and min_idle_instances.
  let lower_conc = WasmManifestLimits { max_concurrent_instances: Some(1), ..WasmManifestLimits::default() };
  let clamped_conc = host_ceiling.apply_manifest_limits(&lower_conc).unwrap();
  assert_eq!(clamped_conc.max_concurrent_instances, 1);
  assert_eq!(clamped_conc.prewarm_instances, 1);
  assert_eq!(clamped_conc.min_idle_instances, 1);

  // Direct clamp_to enforces pool_total_component_instances ceiling when pooling allocator is enabled.
  let tight_pool_ceiling = WasmResourceLimits { max_concurrent_instances: 8, prewarm_instances: 6, min_idle_instances: 6, pool_total_component_instances: 2, ..WasmResourceLimits::default() };
  let req = WasmResourceLimits { max_concurrent_instances: 8, prewarm_instances: 8, min_idle_instances: 8, ..WasmResourceLimits::default() };
  let clamped_pool = req.clamp_to(&tight_pool_ceiling);
  assert_eq!(clamped_pool.prewarm_instances, 2);
  assert_eq!(clamped_pool.min_idle_instances, 2);

  // Postcard round-trip preserves prewarm_instances and min_idle_instances.
  let manifest = WasmPluginManifest::new("prewarm-rt").with_limits(tighter);
  let decoded: WasmPluginManifest = decode_postcard(&encode_postcard(&manifest).unwrap()).unwrap();
  assert_eq!(decoded, manifest);
}

#[test]
fn manifest_and_signature_deny_unknown_fields() {
  use serde::Deserialize;
  use serde::de::value::{Error as ValueDeError, MapDeserializer};

  let ok_manifest: WasmPluginManifest = WasmPluginManifest::deserialize(MapDeserializer::<_, ValueDeError>::new([("name", "strict-ok")].into_iter())).expect("known manifest fields deserialize");
  assert_eq!(ok_manifest.name, "strict-ok");

  let err_manifest = WasmPluginManifest::deserialize(MapDeserializer::<_, ValueDeError>::new([("name", "strict-bad"), ("unknown_capability", "all")].into_iter()))
    .expect_err("unknown field in WasmPluginManifest must fail deserialization");
  assert!(err_manifest.to_string().contains("unknown field"), "unexpected manifest error: {err_manifest}");

  let err_sig = WasmArtifactSignatureBody::deserialize(MapDeserializer::<_, ValueDeError>::new([("unexpected_sig_field", "x")].into_iter()))
    .expect_err("unknown field in WasmArtifactSignatureBody must fail deserialization");
  assert!(err_sig.to_string().contains("unknown field"), "unexpected signature error: {err_sig}");
}
