use crate::common::{self, TempDir};

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_core::{Context, FiberOptions, FiberSnapshot, FiberState};
use cordis_package_wasm::{
  WasmConfigEntry, WasmConfigField, WasmConfigFieldType, WasmConfigSchema, WasmConfigValue, WasmHostError, WasmManifestLimits, WasmManifestSignature, WasmPluginConfig, WasmPluginLoader,
  WasmPluginManifest, WasmPluginObserver, WasmResourceLimits, WasmRpcService, WasmSignatureVerifier, WasmTrustPolicy, WasmWasiPolicy, WasmWasiStdioMode, decode_postcard, encode_postcard,
  find_wasm_sidecar_manifest, load_wasm_sidecar_manifest, sha256_hex,
};
use cordis_spec::ConfigValue;
use serde::{Deserialize, Serialize};

fn make_sig_verifier(expected_algo: &'static str, calls: Arc<AtomicUsize>, accept: bool) -> WasmSignatureVerifier {
  Arc::new(move |_wasm_bytes: &[u8], _manifest: &WasmPluginManifest, signature: &WasmManifestSignature| {
    calls.fetch_add(1, Ordering::SeqCst);
    if !accept {
      return Err("signature rejected by test verifier".to_owned());
    }
    if signature.algorithm != expected_algo {
      return Err(format!("unexpected algorithm {}", signature.algorithm));
    }
    Ok(())
  })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RevTag {
  rev: u32,
}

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
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);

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
  let compiled_a = loader.compile_bytes_with_manifest_async(&manifest_a, wasm_call_a).await.unwrap();
  let obs_a = WasmPluginObserver::new();
  let comp_a = loader.into_component_with_manifest(compiled_a, &manifest_a, Some(obs_a.clone())).unwrap();
  let fiber_a = ctx.components().use_component_with(comp_a, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  fiber_a.settle().await;
  assert_eq!(fiber_a.state(), FiberState::Active);

  // Plugin A trying to call svc_b fails because manifest_a only declares svc_a.
  let wasm_call_b = common::build_service_calling_plugin_wasm("svc_b", "ping", None);
  let compiled_a_bad = loader.compile_bytes_with_manifest_async(&manifest_a, wasm_call_b).await.unwrap();
  let comp_a_bad = loader.into_component_with_manifest(compiled_a_bad, &manifest_a, None).unwrap();
  let fiber_a_bad = ctx.components().use_component_with(comp_a_bad, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  fiber_a_bad.settle().await;
  assert_eq!(fiber_a_bad.state(), FiberState::Failed);

  // Plugin A payload > 64 bytes is rejected by its tightened per-plugin manifest limit.
  let wasm_call_a_big = common::build_service_calling_plugin_wasm_with_payload("svc_a", "ping", &[b'x'; 80], None);
  let compiled_a_big = loader.compile_bytes_with_manifest_async(&manifest_a, wasm_call_a_big).await.unwrap();
  let comp_a_big = loader.into_component_with_manifest(compiled_a_big, &manifest_a, None).unwrap();
  let fiber_a_big = ctx.components().use_component_with(comp_a_big, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  fiber_a_big.settle().await;
  assert_eq!(fiber_a_big.state(), FiberState::Failed);

  // Plugin B with default payload limit succeeds on 80-byte payload to svc_b.
  let wasm_call_b_big = common::build_service_calling_plugin_wasm_with_payload("svc_b", "ping", &[b'x'; 80], None);
  let compiled_b_big = loader.compile_bytes_with_manifest_async(&manifest_b, wasm_call_b_big).await.unwrap();
  let comp_b_big = loader.into_component_with_manifest(compiled_b_big, &manifest_b, None).unwrap();
  let fiber_b_big = ctx.components().use_component_with(comp_b_big, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  fiber_b_big.settle().await;
  assert_eq!(fiber_b_big.state(), FiberState::Active);

  // Event isolation: Plugin A can subscribe to "a:ping", Plugin B (empty allowed_events) is denied.
  let wasm_sub_a = common::build_event_pubsub_plugin_wasm("a:ping", "svc_a");
  let comp_sub_a = loader.into_component_with_manifest(loader.compile_bytes_with_manifest_async(&manifest_a, wasm_sub_a.clone()).await.unwrap(), &manifest_a, None).unwrap();
  let f_sub_a = ctx.components().use_component_with(comp_sub_a, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  f_sub_a.settle().await;
  assert_eq!(f_sub_a.state(), FiberState::Active);

  let comp_sub_b = loader.into_component_with_manifest(loader.compile_bytes_with_manifest_async(&manifest_b, wasm_sub_a).await.unwrap(), &manifest_b, None).unwrap();
  let f_sub_b = ctx.components().use_component_with(comp_sub_b, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  f_sub_b.settle().await;
  assert_eq!(f_sub_b.state(), FiberState::Failed);

  let _ = fiber_a.dispose().await;
  let _ = fiber_b_big.dispose().await;
  let _ = f_sub_a.dispose().await;
}

#[tokio::test]
async fn manifest_sha256_and_signature_verifier_enforce_integrity() {
  let wasm_v1 = common::build_static_plugin_wasm(&encode_postcard(&RevTag { rev: 1 }).unwrap(), &[]);
  let wasm_v2 = common::build_static_plugin_wasm(&encode_postcard(&RevTag { rev: 2 }).unwrap(), &[]);
  let hash_v1 = sha256_hex(&wasm_v1);
  let wrong_hash = "0".repeat(64);

  let calls = Arc::new(AtomicUsize::new(0));
  let accepting_verifier = make_sig_verifier("ml-dsa-65", Arc::clone(&calls), true);
  let loader = WasmPluginLoader::with_defaults().unwrap().with_signature_verifier(accepting_verifier);

  let sig = WasmManifestSignature { algorithm: "ml-dsa-65".to_owned(), public_key: vec![1, 2, 3, 4], signature: vec![0xde, 0xad, 0xbe, 0xef] };

  let manifest_v1 = WasmPluginManifest::new("signed-plugin").with_expected_sha256(hash_v1.to_uppercase()).with_signature(sig.clone());
  let compiled_v1 = loader.compile_bytes_with_manifest_async(&manifest_v1, wasm_v1.clone()).await.unwrap();
  assert_eq!(calls.load(Ordering::SeqCst), 1);

  let bad_hash_manifest = WasmPluginManifest::new("signed-plugin").with_expected_sha256(wrong_hash);
  assert!(matches!(loader.compile_bytes_with_manifest_async(&bad_hash_manifest, wasm_v1.clone()).await, Err(WasmHostError::IntegrityMismatch { .. })));

  let rejecting_loader = WasmPluginLoader::with_defaults().unwrap().with_signature_verifier(make_sig_verifier("ml-dsa-65", Arc::clone(&calls), false));
  assert!(matches!(rejecting_loader.compile_bytes_with_manifest_async(&manifest_v1, wasm_v1.clone()).await, Err(WasmHostError::IntegrityMismatch { .. })));

  let plain_loader = WasmPluginLoader::with_defaults().unwrap();
  assert!(matches!(plain_loader.compile_bytes_with_manifest_async(&manifest_v1, wasm_v1).await, Err(WasmHostError::IntegrityMismatch { .. })));

  assert!(matches!(loader.compile_bytes_with_manifest_async(&manifest_v1, wasm_v2).await, Err(WasmHostError::IntegrityMismatch { .. })));

  let ctx = Context::new();
  let comp_v1 = loader.into_component_with_manifest(compiled_v1, &manifest_v1, None).unwrap();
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
    .with_expected_sha256("a".repeat(64))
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
    cordis_package_wasm::SERVICE_ENV,
    cordis_package_wasm::SERVICE_FS,
    cordis_package_wasm::SERVICE_HTTP,
    cordis_package_wasm::SERVICE_KV,
    cordis_package_wasm::SERVICE_LOGGER,
    cordis_package_wasm::SERVICE_SERVER,
    cordis_package_wasm::SERVICE_SSR,
    cordis_package_wasm::SERVICE_TIMER,
    cordis_package_wasm::SERVICE_VARIABLES,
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
  optional_schema.validate_config_entries("opt-plugin", &[scalar("", WasmConfigValue::Null)]).expect("null root passes optional schema");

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
        scalar("meta", WasmConfigValue::Object(vec![WasmConfigField { key: "k".to_owned(), node: 0 }])),
        scalar("extra", WasmConfigValue::Null),
        scalar("undeclared", WasmConfigValue::Bool(false)),
      ],
    )
    .expect("valid entries pass non-strict schema");

  let err = optional_schema.validate_config_entries("opt-plugin", &[scalar("", WasmConfigValue::String("scalar-root".to_owned()))]).unwrap_err();
  assert!(err.to_string().contains("config must be an object"));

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
  let compiled = loader.compile_bytes_async("direct-schema", wasm).await.unwrap();

  let manifest = WasmPluginManifest::new("direct-schema").with_config_schema(WasmConfigSchema::new().with_strict(true).with_field("token", WasmConfigFieldType::String, true).with_field(
    "retries",
    WasmConfigFieldType::Int,
    false,
  ));

  let ctx = Context::new();

  let comp_missing = loader.into_component_with_manifest(compiled.clone(), &manifest, None).unwrap();
  let fiber_missing = ctx.components().use_component_with(comp_missing, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_ne!(fiber_missing.settle().await, FiberSnapshot::Active);

  let comp_unknown = loader.into_component_with_manifest(compiled.clone(), &manifest, None).unwrap();
  let unknown_cfg = ConfigValue::object(vec![("token".to_owned(), ConfigValue::String("abc".to_owned())), ("extra".to_owned(), ConfigValue::Bool(true))]);
  let fiber_unknown = ctx.components().use_component_with(comp_unknown, Arc::new(WasmPluginConfig::from_value(&unknown_cfg).unwrap()), FiberOptions::default()).unwrap();
  assert_ne!(fiber_unknown.settle().await, FiberSnapshot::Active);

  let observer = WasmPluginObserver::new();
  let comp_ok = loader.into_component_with_manifest(compiled, &manifest, Some(observer.clone())).unwrap();
  let ok_cfg = ConfigValue::object(vec![("token".to_owned(), ConfigValue::String("abc".to_owned())), ("retries".to_owned(), ConfigValue::Int(3))]);
  let fiber_ok = ctx.components().use_component_with(comp_ok, Arc::new(WasmPluginConfig::from_value(&ok_cfg).unwrap()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_ok.settle().await, FiberSnapshot::Active);
  assert_eq!(observer.latest_handle().unwrap().call_service_bytes("s", "m", &[]).await.unwrap(), b"ok");
  let _ = fiber_ok.dispose().await;
}
