use crate::common;
use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject};
use cordis_integrity::{ML_DSA_65_SEED_LEN, MlDsa65Keypair, blake3_hash};
use cordis_package_wasm::signature::sign_manifest_ml_dsa_65_signature;
use cordis_package_wasm::{
  WasmConfigEntry, WasmConfigFieldType, WasmConfigSchema, WasmConfigValue, WasmHostError, WasmLifecycleStage, WasmPluginConfig, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver,
  WasmResourceLimits, WasmSignatureEnvelope, WasmTrustPolicy, WasmTrustStore, WasmWasiPolicy, decode_postcard, read_regular_file_bounded_io, sha256_bytes, sha256_hex,
};
use cordis_spec::ConfigValue;
use std::sync::Arc;

const MAX_WASI_ENV_ENTRY_BYTES: usize = 4096;
const MAX_WASI_TOTAL_ENV_BYTES: usize = 65536;
const MAX_WASI_ARG_BYTES: usize = 4096;
const MAX_WASI_TOTAL_ARGS_BYTES: usize = 65536;

// ---------------------------------------------------------------------------
// A1: Strict manifest-driven compilation enforces trust across bytes & files
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a1_strict_manifest_compile_enforces_in_memory_and_bound_sidecar_trust() {
  let dir = common::TempDir::new("sec-a1");

  let wasm_path = dir.join("plugin.wasm");
  let sig_path = WasmSignatureEnvelope::sidecar_path_for(&wasm_path);
  let wasm_bytes = common::build_static_plugin_wasm(b"ok", b"pong");
  let digest = blake3_hash(&wasm_bytes);
  std::fs::write(&wasm_path, &wasm_bytes).unwrap();

  let kp = MlDsa65Keypair::generate().unwrap();
  let mut trust_store = WasmTrustStore::new();
  let expected_key_id = trust_store.insert(kp.public_key().clone()).unwrap();

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_store(trust_store);
  assert_eq!(loader.trust_policy(), WasmTrustPolicy::Strict);

  let default_manifest = WasmPluginManifest::new("plugin");
  assert!(!default_manifest.has_policy_overrides());
  let unsigned_manifest = WasmPluginManifest::new("plugin").with_allowed_events(["evt:a"]);
  assert!(unsigned_manifest.has_policy_overrides());

  assert!(WasmPluginManifest::new("p").with_inject(["svc"]).has_policy_overrides());
  assert!(WasmPluginManifest::new("p").with_allowed_events(["evt"]).has_policy_overrides());
  assert!(WasmPluginManifest::new("p").with_allowed_outbound_hosts(["example.com"]).has_policy_overrides());
  assert!(WasmPluginManifest::new("p").with_allowed_env(["API_KEY"]).has_policy_overrides());
  assert!(WasmPluginManifest::new("p").with_allowed_kv_stores(["store"]).has_policy_overrides());
  assert!(WasmPluginManifest::new("p").with_allowed_variables(["var"]).has_policy_overrides());
  assert!(WasmPluginManifest::new("p").with_allowed_provides(["custom_svc"]).has_policy_overrides());
  assert!(WasmPluginManifest::new("p").with_fs_root("/data").has_policy_overrides());
  assert!(WasmPluginManifest::new("p").with_profile(cordis_package_wasm::WasmResourceProfile::Standard).has_policy_overrides());
  assert!(WasmPluginManifest::new("p").with_limits(cordis_package_wasm::WasmManifestLimits::default()).has_policy_overrides());
  assert!(WasmPluginManifest::new("p").with_wasi(WasmWasiPolicy::default()).has_policy_overrides());
  assert!(WasmPluginManifest::new("p").with_config_schema(cordis_package_wasm::WasmConfigSchema::new()).has_policy_overrides());

  assert!(matches!(loader.compile_bytes_with_manifest_async(&default_manifest, wasm_bytes.clone()).await, Err(WasmHostError::UnsignedPluginRejected { .. })));
  assert!(matches!(loader.compile_file_with_manifest_async(&wasm_path, &default_manifest).await, Err(WasmHostError::MissingSignature { .. })));

  let detached = WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_bytes, Some("plugin".to_owned())).unwrap();
  std::fs::write(&sig_path, detached.to_postcard().unwrap()).unwrap();

  let sidecar_async = loader
    .compile_file_with_manifest_if_changed_async(&wasm_path, &default_manifest, None)
    .await
    .expect("default manifest with bound detached sidecar must succeed")
    .expect("forced compile must return Some");
  assert_eq!(sidecar_async.digest(), digest);
  assert_eq!(sidecar_async.signer_key_id(), Some(expected_key_id));

  let err = loader.compile_file_with_manifest_if_changed_async(&wasm_path, &unsigned_manifest, None).await.err().expect("unsigned manifest with policy overrides must reject");
  assert!(matches!(err, WasmHostError::UnsignedPluginRejected { .. }));

  std::fs::remove_file(&sig_path).unwrap();
  let manifest_sig = sign_manifest_ml_dsa_65_signature(kp.secret_key(), &wasm_bytes, &unsigned_manifest).unwrap();
  let signed_manifest = unsigned_manifest.clone().with_signature(manifest_sig);

  let compiled_async =
    loader.compile_file_with_manifest_if_changed_async(&wasm_path, &signed_manifest, None).await.expect("manifest-bound signature must succeed").expect("forced compile must return Some");
  assert_eq!(compiled_async.digest(), digest);
  assert_eq!(compiled_async.signer_key_id(), Some(expected_key_id));

  let tampered_manifest = signed_manifest.with_allowed_events(["evt:a", "evt:escalated"]);
  assert!(matches!(loader.compile_file_with_manifest_async(&wasm_path, &tampered_manifest).await, Err(WasmHostError::IntegrityMismatch { .. })));
}

// ---------------------------------------------------------------------------
// A2: WasmWasiPolicy::clamp_to fail-closed empty ceilings & byte caps
// ---------------------------------------------------------------------------

#[test]
fn a2_wasi_policy_clamp_to_fails_closed_on_empty_ceiling_and_enforces_byte_caps() {
  let empty_ceiling = WasmWasiPolicy::bounded_logger();
  let requested = WasmWasiPolicy::bounded_logger().with_env("SECRET", "leaked").with_args(["--flag", "val"]);

  let clamped = requested.clamp_to(&empty_ceiling, true, true, true, true, true, true, 64, 64, 1024, 4096);
  assert!(clamped.env.is_empty(), "empty ceiling.env must fail closed");
  assert!(clamped.args.is_empty(), "empty ceiling.args must fail closed");

  let mut env_ceiling = WasmWasiPolicy::bounded_logger();
  let mut env_req = WasmWasiPolicy::bounded_logger();
  let oversized_val = "x".repeat(MAX_WASI_ENV_ENTRY_BYTES + 1);
  env_ceiling = env_ceiling.with_env("TOO_BIG", "allow");
  env_req = env_req.with_env("TOO_BIG", oversized_val);

  let chunk_val = "v".repeat(3000);
  for i in 0..30 {
    let key = format!("K{i:02}");
    env_ceiling = env_ceiling.with_env(key.clone(), "allow");
    env_req = env_req.with_env(key, chunk_val.clone());
  }

  let clamped_env = env_req.clamp_to(&env_ceiling, true, true, true, true, true, true, 100, 100, 1024, 4096);
  assert!(!clamped_env.env.contains_key("TOO_BIG"));
  let total_env_bytes: usize = clamped_env.env.iter().map(|(k, v)| k.len() + v.len()).sum();
  assert!(total_env_bytes <= MAX_WASI_TOTAL_ENV_BYTES);
  assert!(!clamped_env.env.is_empty());

  let oversized_arg = "a".repeat(MAX_WASI_ARG_BYTES + 1);
  let valid_arg = "b".repeat(3000);
  let mut args_vec = vec![oversized_arg];
  for _ in 0..30 {
    args_vec.push(valid_arg.clone());
  }
  let args_ceiling = WasmWasiPolicy::bounded_logger().with_args(args_vec.clone());
  let args_req = WasmWasiPolicy::bounded_logger().with_args(args_vec);

  let clamped_args = args_req.clamp_to(&args_ceiling, true, true, true, true, true, true, 100, 100, 1024, 4096);
  assert!(clamped_args.args.iter().all(|a| a.len() <= MAX_WASI_ARG_BYTES));
  let total_args_bytes: usize = clamped_args.args.iter().map(String::len).sum();
  assert!(total_args_bytes <= MAX_WASI_TOTAL_ARGS_BYTES);
  assert!(!clamped_args.args.is_empty());
}

// ---------------------------------------------------------------------------
// A3: Bounded module reads reject symlinks (O_NOFOLLOW) and non-regular files
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a3_module_reads_reject_symlinks_and_non_regular_files() {
  let dir = common::TempDir::new("sec-a3");

  let real_wasm = dir.join("real.wasm");
  std::fs::write(&real_wasm, common::build_static_plugin_wasm(b"ok", b"ok")).unwrap();

  let dir_as_wasm = dir.join("dir_fake.wasm");
  std::fs::create_dir_all(&dir_as_wasm).unwrap();

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_module_root(&dir);

  loader.compile_file_async(&real_wasm).await.expect("regular .wasm file must compile");
  assert!(loader.compile_file_async(&dir_as_wasm).await.is_err(), "directory must be rejected");

  #[cfg(unix)]
  {
    let link_wasm = dir.join("symlink.wasm");
    std::os::unix::fs::symlink(&real_wasm, &link_wasm).unwrap();
    assert!(loader.compile_file_async(&link_wasm).await.is_err(), "symlinked .wasm must be rejected by O_NOFOLLOW");
  }
}

// ---------------------------------------------------------------------------
// B1: Guest return paths enforce limits.max_payload_bytes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn b1_guest_return_paths_enforce_max_payload_bytes() {
  let limits = WasmResourceLimits { max_payload_bytes: 64, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  let big_reply = vec![0x42u8; 128];
  let wasm = common::build_static_plugin_wasm(b"init", &big_reply);
  let compiled = loader.compile_bytes_async("big-return", wasm).await.unwrap();
  let observer = WasmPluginObserver::new();
  let comp = loader.into_component_with_observer(compiled, Inject::default(), Some(observer.clone()));

  let ctx = Context::new();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  let handle = observer.latest_handle().unwrap();
  let err = handle.call_service_bytes("svc", "big", &[]).await.expect_err("oversized on-call return must be rejected");
  let inner_err = match &err {
    WasmHostError::Plugin { source, .. } => source.as_ref(),
    other => other,
  };
  assert!(matches!(inner_err, WasmHostError::PayloadTooLarge { actual_bytes: 128, max_bytes: 64 }), "expected PayloadTooLarge(128 > 64), got: {err:?}");
  fiber.dispose().await.unwrap();
}

// ---------------------------------------------------------------------------
// B2: Subscriptions are drained and rejected during guest dispose()
// ---------------------------------------------------------------------------

fn build_subscribe_in_dispose_plugin_wasm(init_topic: &str, dispose_topic: &str) -> Vec<u8> {
  fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("\\{b:02x}")).collect()
  }
  let init_hex = hex(init_topic.as_bytes());
  let init_len = init_topic.len();
  let disp_hex = hex(dispose_topic.as_bytes());
  let disp_len = dispose_topic.len();

  let wat = format!(
    r#"
(component
  (import "cordis:plugin/host@1.0.0" (instance $host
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

  (alias export $host "subscribe" (func $host_sub))
  (core func $core_host_sub (canon lower (func $host_sub) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 1))
    (import "env" "host_sub" (func $host_sub (param i32 i32 i32)))

    (data (i32.const 64) "{init_hex}")
    (data (i32.const 128) "{disp_hex}")

    (func (export "apply") (param i32 i32) (result i32)
      (call $host_sub (i32.const 64) (i32.const {init_len}) (i32.const 256))
      (if (i32.ne (i32.load8_u (i32.const 256)) (i32.const 0))
        (then (unreachable))
      )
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

    ;; dispose: attempts to subscribe to dispose_topic; expects Err (tag != 0).
    (func (export "dispose")
      (call $host_sub (i32.const 128) (i32.const {disp_len}) (i32.const 256))
      (if (i32.eq (i32.load8_u (i32.const 256)) (i32.const 0))
        (then (unreachable))
      )
    )
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "host_sub" (func $core_host_sub))
    ))
  ))

  {}
)
"#,
    common::GUEST_LIFTS_AND_EXPORT_WAT
  );
  wat::parse_str(&wat).expect("build_subscribe_in_dispose_plugin_wasm WAT")
}

#[tokio::test]
async fn b2_dispose_closes_wire_subscriptions_before_guest_dispose_and_leaks_zero_hooks() {
  let wasm = build_subscribe_in_dispose_plugin_wasm("topic:init", "topic:dispose-leak");
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_events(["topic:init", "topic:dispose-leak"]);

  let compiled = loader.compile_bytes_async("dispose-sub-test", wasm).await.unwrap();
  let observer = WasmPluginObserver::new();
  let comp = loader.into_component_with_observer(compiled, Inject::default(), Some(observer.clone()));

  let ctx = Context::new();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  let wire = cordis_package_wasm::host::Wire::for_context(&ctx).unwrap();
  assert_eq!(wire.topic_count(), 1);

  fiber.dispose().await.expect("dispose must reject subscribe-during-dispose and succeed cleanly");
  assert_eq!(wire.topic_count(), 0);
}

// ---------------------------------------------------------------------------
// C1: Config schema fails closed on undecodable postcard config bytes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn c1_config_schema_fails_closed_on_undecodable_postcard_bytes() {
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let wasm = common::build_static_plugin_wasm(b"init", b"ok");
  let compiled = loader.compile_bytes_async("schema-fail-closed", wasm).await.unwrap();

  let schema_manifest = WasmPluginManifest::new("schema-fail-closed").with_config_schema(WasmConfigSchema::new().with_strict(true).with_field("token", WasmConfigFieldType::String, false).with_field(
    "retries",
    WasmConfigFieldType::Int,
    false,
  ));
  let no_schema_manifest = WasmPluginManifest::new("no-schema");

  // Confirm the test payload fails both ConfigValue and Vec<WasmConfigEntry> postcard decodes.
  let malformed_bytes = vec![0xffu8; 8];
  assert!(decode_postcard::<ConfigValue>(&malformed_bytes).is_err());
  assert!(decode_postcard::<Vec<WasmConfigEntry>>(&malformed_bytes).is_err());

  let ctx = Context::new();

  // 1. Undecodable postcard config bytes must be rejected when config_schema is declared.
  let comp_bad = loader.into_component_with_manifest(compiled.clone(), &schema_manifest, None).unwrap();
  let fiber_bad = ctx.components().use_component_with(comp_bad, Arc::new(WasmPluginConfig::from_raw(malformed_bytes.clone())), FiberOptions::default()).unwrap();
  assert_ne!(fiber_bad.settle().await, FiberSnapshot::Active, "undecodable postcard config bytes must fail config_schema validation");

  // 2. Valid ConfigValue payload succeeds against config_schema.
  let obs_val = WasmPluginObserver::new();
  let comp_val = loader.into_component_with_manifest(compiled.clone(), &schema_manifest, Some(obs_val.clone())).unwrap();
  let valid_cfg = ConfigValue::object(vec![("token".to_owned(), ConfigValue::String("secret".to_owned())), ("retries".to_owned(), ConfigValue::Int(2))]);
  let fiber_val = ctx.components().use_component_with(comp_val, Arc::new(WasmPluginConfig::from_value(&valid_cfg).unwrap()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_val.settle().await, FiberSnapshot::Active);
  assert_eq!(obs_val.latest_handle().unwrap().call_service_bytes("s", "m", &[]).await.unwrap(), b"ok");
  fiber_val.dispose().await.unwrap();

  // 3. Valid Vec<WasmConfigEntry> payload succeeds against config_schema.
  let obs_entries = WasmPluginObserver::new();
  let comp_entries = loader.into_component_with_manifest(compiled.clone(), &schema_manifest, Some(obs_entries.clone())).unwrap();
  let entries = vec![
    WasmConfigEntry { key: "token".to_owned(), value: WasmConfigValue::String("secret".to_owned()), nodes: Vec::new() },
    WasmConfigEntry { key: "retries".to_owned(), value: WasmConfigValue::Int(5), nodes: Vec::new() },
  ];
  let fiber_entries = ctx.components().use_component_with(comp_entries, Arc::new(WasmPluginConfig::from_entries(&entries).unwrap()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_entries.settle().await, FiberSnapshot::Active);
  assert_eq!(obs_entries.latest_handle().unwrap().call_service_bytes("s", "m", &[]).await.unwrap(), b"ok");
  fiber_entries.dispose().await.unwrap();

  // 4. Empty config bytes still succeed against optional-only config_schema.
  let comp_empty = loader.into_component_with_manifest(compiled.clone(), &schema_manifest, None).unwrap();
  let fiber_empty = ctx.components().use_component_with(comp_empty, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_empty.settle().await, FiberSnapshot::Active);
  fiber_empty.dispose().await.unwrap();

  // 5. Plugins without config_schema continue to accept arbitrary raw config bytes.
  let comp_no_schema = loader.into_component_with_manifest(compiled, &no_schema_manifest, None).unwrap();
  let fiber_no_schema = ctx.components().use_component_with(comp_no_schema, Arc::new(WasmPluginConfig::from_raw(malformed_bytes)), FiberOptions::default()).unwrap();
  assert_eq!(fiber_no_schema.settle().await, FiberSnapshot::Active);
  fiber_no_schema.dispose().await.unwrap();
}

// ---------------------------------------------------------------------------
// C2: into_component_with_manifest enforces expected_sha256 (fresh & cached)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn c2_into_component_with_manifest_enforces_expected_sha256_including_cached_plugins() {
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let wasm = common::build_static_plugin_wasm(b"init", b"sha256-ok");
  let expected_sha256_bytes = sha256_bytes(&wasm);
  let expected_sha256 = sha256_hex(&wasm);
  let wrong_sha256 = "0".repeat(64);

  // Compile once (cache miss) and again (LRU cache hit) to verify both paths carry sha256.
  let compiled_fresh = loader.compile_bytes_async("sha256-plugin", wasm.clone()).await.unwrap();
  let compiled_cached = loader.compile_bytes_async("sha256-plugin", wasm).await.unwrap();
  assert_eq!(loader.compile_count(), 1, "second compile must hit the LRU component cache");
  assert!(compiled_cached.same_pre(&compiled_fresh));
  assert_eq!(compiled_fresh.sha256(), expected_sha256_bytes);
  assert_eq!(compiled_cached.sha256(), expected_sha256_bytes);

  for (label, compiled) in [("fresh", compiled_fresh), ("cached", compiled_cached)] {
    // 1. Mismatched expected_sha256 fails with IntegrityMismatch and records wasm.rejected.
    let mismatch_manifest = WasmPluginManifest::new("sha256-plugin").with_expected_sha256(wrong_sha256.clone());
    let ledger_before = loader.ledger_len();
    let err = loader.into_component_with_manifest(compiled.clone(), &mismatch_manifest, None).err().unwrap_or_else(|| panic!("{label}: mismatched expected_sha256 must fail"));
    match err {
      WasmHostError::IntegrityMismatch { plugin_name, reason } => {
        assert_eq!(plugin_name, "sha256-plugin");
        assert!(reason.contains("sha256 mismatch"), "unexpected mismatch reason: {reason}");
      }
      other => panic!("{label}: expected IntegrityMismatch, got {other:?}"),
    }
    assert_eq!(loader.ledger_len(), ledger_before + 1);
    assert_eq!(loader.ledger_snapshot().entries().last().unwrap().kind, "wasm.rejected");
    assert!(loader.verify_ledger().is_ok());

    // 2. Malformed expected_sha256 fails with InvalidManifest (preserving parse_sha256_hex semantics).
    for bad_hex in ["not-hex", "sha256:zzzz", "deadbeef"] {
      let malformed_manifest = WasmPluginManifest::new("sha256-plugin").with_expected_sha256(bad_hex);
      let err = loader.into_component_with_manifest(compiled.clone(), &malformed_manifest, None).err().unwrap_or_else(|| panic!("{label}: malformed expected_sha256 {bad_hex:?} must fail"));
      match err {
        WasmHostError::InvalidManifest(msg) => {
          assert!(msg.contains("invalid expected_sha256"), "unexpected error message for {bad_hex:?}: {msg}");
        }
        other => panic!("{label}: expected InvalidManifest for {bad_hex:?}, got {other:?}"),
      }
    }

    // 3. Matching expected_sha256 (plain, uppercase, and sha256:-prefixed) succeeds and runs.
    let ctx = Context::new();
    for matching_hex in [expected_sha256.clone(), expected_sha256.to_uppercase(), format!("sha256:{expected_sha256}")] {
      let ok_manifest = WasmPluginManifest::new("sha256-plugin").with_expected_sha256(matching_hex);
      let obs = WasmPluginObserver::new();
      let comp = loader.into_component_with_manifest(compiled.clone(), &ok_manifest, Some(obs.clone())).unwrap();
      let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
      assert_eq!(fiber.settle().await, FiberSnapshot::Active);
      assert_eq!(obs.latest_handle().unwrap().call_service_bytes("s", "m", &[]).await.unwrap(), b"sha256-ok");
      fiber.dispose().await.unwrap();
    }
  }
}

fn assert_compile_payload_too_large(err: WasmHostError, expected_plugin: &str, expected_actual: usize, expected_max: usize) {
  assert_eq!(err.stage(), Some(WasmLifecycleStage::Compile));
  assert_eq!(err.plugin_name(), Some(expected_plugin));
  match err {
    WasmHostError::Plugin { source, .. } => match *source {
      WasmHostError::PayloadTooLarge { actual_bytes, max_bytes } => {
        assert_eq!(actual_bytes, expected_actual);
        assert_eq!(max_bytes, expected_max);
      }
      other => panic!("expected PayloadTooLarge inner error, got {other:?}"),
    },
    other => panic!("expected WasmHostError::Plugin wrapper, got {other:?}"),
  }
}

#[tokio::test]
async fn in_memory_compile_methods_reject_oversized_bytes_before_hashing_or_compiling() {
  let valid_bytes = common::build_static_plugin_wasm(&[], &[]);
  assert!(valid_bytes.len() > 64);
  let max_bytes = 64usize;
  let oversized = vec![0xAAu8; max_bytes + 17];

  let kp = MlDsa65Keypair::from_seed(&[0x42u8; ML_DSA_65_SEED_LEN]);
  let trust_store = WasmTrustStore::new().with_key(kp.public_key().clone());
  let envelope = WasmSignatureEnvelope::sign(kp.secret_key(), b"small", Some("oversized-signed".into())).expect("sign envelope");

  let strict_loader = WasmPluginLoader::new(WasmResourceLimits { max_wasm_module_bytes: max_bytes, ..WasmResourceLimits::default() })
    .expect("create strict loader")
    .with_trust_policy(WasmTrustPolicy::Strict)
    .with_trust_store(trust_store);

  let manifest = WasmPluginManifest::new("oversized-manifest");

  let err = strict_loader.compile_bytes_async("oversized-async", oversized.clone()).await.err().expect("compile_bytes_async must reject oversized slice");
  assert_compile_payload_too_large(err, "oversized-async", oversized.len(), max_bytes);

  let err = strict_loader.compile_signed_bytes_async("oversized-signed", oversized.clone(), envelope).await.err().expect("compile_signed_bytes_async must reject oversized slice");
  assert_compile_payload_too_large(err, "oversized-signed", oversized.len(), max_bytes);

  let err = strict_loader.compile_bytes_with_manifest_async(&manifest, oversized.clone()).await.err().expect("compile_bytes_with_manifest_async must reject oversized slice");
  assert_compile_payload_too_large(err, "oversized-manifest", oversized.len(), max_bytes);

  assert_eq!(strict_loader.compile_count(), 0, "oversized bytes must never reach compilation");
  assert_eq!(strict_loader.ledger_len(), 0, "oversized bytes must be rejected before hashing or recording ledger events");

  let ok_loader = WasmPluginLoader::new(WasmResourceLimits { max_wasm_module_bytes: valid_bytes.len(), ..WasmResourceLimits::default() })
    .expect("create ok loader")
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  assert!(ok_loader.compile_bytes_async("exact-fit", valid_bytes).await.is_ok());
}

#[test]
fn trust_store_load_from_path_enforces_file_size_symlink_and_dir_entry_bounds() {
  let dir = common::TempDir::new("hardening-trust-bounds");

  let oversized_single = dir.join("oversized.pk");
  let oversized_len = WasmTrustStore::DEFAULT_MAX_TRUST_STORE_FILE_BYTES + 1;
  std::fs::write(&oversized_single, vec![0x55u8; oversized_len]).unwrap();

  let err = WasmTrustStore::load_from_path(&oversized_single).expect_err("oversized single trust key file must be rejected");
  assert!(matches!(
    err,
    WasmHostError::FileTooLarge { actual_bytes, max_bytes, .. }
      if actual_bytes == oversized_len as u64 && max_bytes == WasmTrustStore::DEFAULT_MAX_TRUST_STORE_FILE_BYTES
  ));

  let dir_oversized = dir.join("dir-with-oversized");
  std::fs::create_dir_all(&dir_oversized).unwrap();
  std::fs::write(dir_oversized.join("bad.pub"), vec![0x77u8; oversized_len]).unwrap();
  let err = WasmTrustStore::load_from_path(&dir_oversized).expect_err("oversized key file in directory must be rejected");
  assert!(matches!(
    err,
    WasmHostError::FileTooLarge { actual_bytes, max_bytes, .. }
      if actual_bytes == oversized_len as u64 && max_bytes == WasmTrustStore::DEFAULT_MAX_TRUST_STORE_FILE_BYTES
  ));

  let dir_too_many = dir.join("dir-too-many");
  std::fs::create_dir_all(&dir_too_many).unwrap();
  for i in 0..=WasmTrustStore::DEFAULT_MAX_TRUST_STORE_DIR_FILES {
    std::fs::write(dir_too_many.join(format!("entry-{i:04}.txt")), b"x").unwrap();
  }
  let err = WasmTrustStore::load_from_path(&dir_too_many).expect_err("directory exceeding max entries must be rejected");
  assert!(matches!(err, WasmHostError::InvalidSignatureEnvelope { .. }));

  #[cfg(unix)]
  {
    let kp = MlDsa65Keypair::from_seed(&[0x19u8; ML_DSA_65_SEED_LEN]);
    let real_key = dir.join("real.pub");
    std::fs::write(&real_key, kp.public_key().to_bytes()).unwrap();

    let sym_single = dir.join("link.pub");
    std::os::unix::fs::symlink(&real_key, &sym_single).unwrap();
    let err = WasmTrustStore::load_from_path(&sym_single).expect_err("symlinked single trust file must be rejected");
    assert!(matches!(err, WasmHostError::Io { .. }));

    let dir_with_symlink = dir.join("dir-with-symlink");
    std::fs::create_dir_all(&dir_with_symlink).unwrap();
    std::os::unix::fs::symlink(&real_key, dir_with_symlink.join("evil.pub")).unwrap();
    let err = WasmTrustStore::load_from_path(&dir_with_symlink).expect_err("symlinked key inside directory must be rejected");
    assert!(matches!(err, WasmHostError::Io { .. }));
  }

  let small = dir.join("small.bin");
  std::fs::write(&small, b"hello-bounded").unwrap();
  let got = read_regular_file_bounded_io(&small, 64).expect("read small regular file");
  assert_eq!(got, b"hello-bounded");
  let err = read_regular_file_bounded_io(&small, 4).expect_err("must reject > max_bytes");
  assert!(matches!(err, WasmHostError::FileTooLarge { actual_bytes: 13, max_bytes: 4, .. }));

  let dir_err = read_regular_file_bounded_io(&dir, 64).expect_err("must reject directory as non-regular file");
  assert!(matches!(dir_err, WasmHostError::Io { .. }));

  #[cfg(unix)]
  {
    let sym_small = dir.join("small.link");
    std::os::unix::fs::symlink(&small, &sym_small).unwrap();
    let sym_err = read_regular_file_bounded_io(&sym_small, 64).expect_err("must reject symlink atomically via O_NOFOLLOW");
    assert!(matches!(sym_err, WasmHostError::Io { .. }));
  }
}

#[cfg(unix)]
#[tokio::test]
async fn confined_module_root_allows_ancestor_symlinks_and_rejects_in_root_symlinks() {
  use std::os::unix::fs::symlink;

  let base = common::TempDir::new("confined-ancestor-sym");
  let real_parent = base.join("real-ancestor");
  let real_root = real_parent.join("workspace");
  let real_sub = real_root.join("plugins");
  std::fs::create_dir_all(&real_sub).unwrap();

  let sym_parent = base.join("sym-ancestor");
  symlink(&real_parent, &sym_parent).unwrap();
  let sym_root = sym_parent.join("workspace");

  let kp = MlDsa65Keypair::generate().unwrap();
  let wasm_bytes = common::build_static_plugin_wasm(b"ok", b"pong");

  let plugin_wasm = real_sub.join("good.wasm");
  let plugin_sig = WasmSignatureEnvelope::sidecar_path_for(&plugin_wasm);
  std::fs::write(&plugin_wasm, &wasm_bytes).unwrap();
  let good_env = WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_bytes, Some("good".to_owned())).unwrap();
  std::fs::write(&plugin_sig, good_env.to_postcard().unwrap()).unwrap();

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trusted_key(kp.public_key().clone()).with_module_root(&sym_root);

  // 1. Loading .wasm + .wasm.sig through a symlinked ancestor above module_root succeeds (absolute & relative).
  let sym_plugin_path = sym_root.join("plugins").join("good.wasm");
  loader.compile_file_async(&sym_plugin_path).await.expect("absolute path through symlinked ancestor above module_root must succeed");
  loader.compile_file_async("plugins/good.wasm").await.expect("relative path inside module_root under symlinked ancestor must succeed");

  // 2. Symlinked .wasm inside module_root fails closed.
  let sym_wasm = real_sub.join("link.wasm");
  symlink(&plugin_wasm, &sym_wasm).unwrap();
  let sym_wasm_env = WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_bytes, Some("link".to_owned())).unwrap();
  std::fs::write(WasmSignatureEnvelope::sidecar_path_for(&sym_wasm), sym_wasm_env.to_postcard().unwrap()).unwrap();
  assert!(matches!(loader.compile_file_async(sym_root.join("plugins/link.wasm")).await, Err(WasmHostError::CapabilityDenied(_))), "symlinked .wasm inside module_root must fail closed");

  // 3. Symlinked .wasm.sig inside module_root pointing to another valid .wasm.sig inside module_root fails closed.
  let target_sig_wasm = real_sub.join("siglink.wasm");
  std::fs::write(&target_sig_wasm, &wasm_bytes).unwrap();
  let other_sig = real_sub.join("real-target.wasm.sig");
  let siglink_env = WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_bytes, Some("siglink".to_owned())).unwrap();
  std::fs::write(&other_sig, siglink_env.to_postcard().unwrap()).unwrap();
  symlink(&other_sig, WasmSignatureEnvelope::sidecar_path_for(&target_sig_wasm)).unwrap();
  assert!(
    matches!(loader.compile_file_async(sym_root.join("plugins/siglink.wasm")).await, Err(WasmHostError::CapabilityDenied(_))),
    "symlinked .wasm.sig inside module_root must fail closed even when target is inside module_root"
  );

  // 4. Symlinked intermediate subdirectory inside module_root fails closed.
  let sym_sub = real_root.join("sym-plugins");
  symlink(&real_sub, &sym_sub).unwrap();
  assert!(matches!(loader.compile_file_async(sym_root.join("sym-plugins/good.wasm")).await, Err(WasmHostError::CapabilityDenied(_))), "symlinked subdirectory inside module_root must fail closed");
  assert!(
    matches!(loader.compile_file_async("sym-plugins/good.wasm").await, Err(WasmHostError::CapabilityDenied(_))),
    "relative path through symlinked subdirectory inside module_root must fail closed"
  );
}

#[cfg(unix)]
#[tokio::test]
async fn unconfined_loader_and_sidecar_manifest_allow_ancestor_symlinks_and_parent_segments_but_reject_leaf_symlinks() {
  use cordis_package_wasm::{encode_postcard, load_wasm_sidecar_manifest};
  use std::os::unix::fs::symlink;

  let base = common::TempDir::new("unconfined-ancestor-sym");
  let real_parent = base.join("real-parent");
  let sibling_dir = real_parent.join("sibling");
  std::fs::create_dir_all(&sibling_dir).unwrap();

  let sym_parent = base.join("sym-parent");
  symlink(&real_parent, &sym_parent).unwrap();

  let wasm_bytes = common::build_static_plugin_wasm(b"ok", b"ok");
  let real_wasm = real_parent.join("plugin.wasm");
  std::fs::write(&real_wasm, &wasm_bytes).unwrap();

  let manifest = WasmPluginManifest::new("sidecar-plugin");
  let real_sidecar = real_parent.join("plugin.wasm.postcard");
  std::fs::write(&real_sidecar, encode_postcard(&manifest).unwrap()).unwrap();

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  // Unconfined compile_file_async & load_wasm_sidecar_manifest succeed through symlinked ancestor and `..` parent segments.
  let via_sym = sym_parent.join("plugin.wasm");
  let via_parent_seg = sym_parent.join("sibling").join("..").join("plugin.wasm");
  loader.compile_file_async(&via_sym).await.expect("unconfined compile_file_async through symlinked ancestor must succeed");
  loader.compile_file_async(&via_parent_seg).await.expect("unconfined compile_file_async through ../ parent segment must succeed");

  let (_, m1) = load_wasm_sidecar_manifest(&via_sym).expect("load_wasm_sidecar_manifest through symlinked ancestor must succeed").expect("sidecar present");
  assert_eq!(m1.name, "sidecar-plugin");
  let (_, m2) = load_wasm_sidecar_manifest(&via_parent_seg).expect("load_wasm_sidecar_manifest through ../ parent segment must succeed").expect("sidecar present");
  assert_eq!(m2.name, "sidecar-plugin");

  // Symlinked leaves must still fail closed.
  let leaf_wasm_link = real_parent.join("leaf-link.wasm");
  symlink(&real_wasm, &leaf_wasm_link).unwrap();
  assert!(loader.compile_file_async(&leaf_wasm_link).await.is_err(), "unconfined compile_file_async must reject symlinked .wasm leaf");

  let sidecar_target_wasm = real_parent.join("sym-sidecar.wasm");
  std::fs::write(&sidecar_target_wasm, &wasm_bytes).unwrap();
  symlink(&real_sidecar, real_parent.join("sym-sidecar.wasm.postcard")).unwrap();
  assert!(load_wasm_sidecar_manifest(&sidecar_target_wasm).is_err(), "unconfined load_wasm_sidecar_manifest must reject symlinked sidecar leaf");
}

#[cfg(unix)]
#[test]
fn trust_store_load_from_path_allows_symlinked_ancestors_and_rejects_symlinked_keys() {
  use std::os::unix::fs::symlink;

  let base = common::TempDir::new("trust-ancestor-sym");
  let real_parent = base.join("real-parent");
  let trust_dir = real_parent.join("keys");
  std::fs::create_dir_all(&trust_dir).unwrap();

  let sym_parent = base.join("sym-parent");
  symlink(&real_parent, &sym_parent).unwrap();

  let kp = MlDsa65Keypair::from_seed(&[0x33u8; ML_DSA_65_SEED_LEN]);
  let key_store = WasmTrustStore::new().with_key(kp.public_key().clone());
  let key_bytes = key_store.to_postcard().unwrap();

  let single_key = real_parent.join("trusted.trust.postcard");
  std::fs::write(&single_key, &key_bytes).unwrap();
  let dir_key = trust_dir.join("k1.trust.postcard");
  std::fs::write(&dir_key, &key_bytes).unwrap();

  // Single key file and key directory under symlinked ancestor both succeed.
  let loaded_single = WasmTrustStore::load_from_path(&sym_parent.join("trusted.trust.postcard")).expect("single trust key under symlinked ancestor must load");
  assert!(loaded_single.get(&kp.public_key().key_id()).is_some());

  let loaded_dir = WasmTrustStore::load_from_path(&sym_parent.join("keys")).expect("trust key directory under symlinked ancestor must load");
  assert!(loaded_dir.get(&kp.public_key().key_id()).is_some());

  // Symlinked key file inside the trust directory fails closed.
  symlink(&single_key, trust_dir.join("evil.trust.postcard")).unwrap();
  let err = WasmTrustStore::load_from_path(&sym_parent.join("keys")).expect_err("symlinked key inside trust directory must fail");
  assert!(matches!(err, WasmHostError::Io { .. }));
}
