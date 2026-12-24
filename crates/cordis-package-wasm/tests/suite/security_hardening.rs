use crate::common;
use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject};
use cordis_integrity::{IntegrityError, ML_DSA_65_SEED_LEN, MlDsa65Keypair, MlDsa65Signature, TrustStore, blake3_hash};
use cordis_package_wasm::{
  WasmConfigEntry, WasmConfigFieldType, WasmConfigSchema, WasmConfigValue, WasmHostError, WasmLifecycleStage, WasmPluginConfig, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver,
  WasmResourceLimits, WasmTrustPolicy, WasmWasiPolicy, decode_postcard, encode_wasm_envelope, read_regular_file_bounded_io, sign_wasm_artifact, verify_wasm_envelope_with_digest,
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
  let sig_path = cordis_package_wasm::wasm_signature_sidecar_path(&wasm_path);
  let wasm_bytes = common::build_static_plugin_wasm(b"ok", b"pong");
  let digest = blake3_hash(&wasm_bytes);
  std::fs::write(&wasm_path, &wasm_bytes).unwrap();

  let kp = MlDsa65Keypair::generate().unwrap();
  let mut trust_store = TrustStore::new();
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

  assert!(matches!(
    loader
      .compile(
        cordis_package_wasm::WasmSource::Bytes { name: default_manifest.name.clone(), bytes: (wasm_bytes.clone()) },
        cordis_package_wasm::CompileOptions { manifest: Some(default_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() }
      )
      .await
      .map(|o| o.unwrap()),
    Err(WasmHostError::UnsignedPluginRejected { .. })
  ));
  assert!(matches!(
    loader
      .compile(
        cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)),
        cordis_package_wasm::CompileOptions { manifest: Some(default_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() }
      )
      .await
      .map(|o| o.unwrap()),
    Err(WasmHostError::MissingSignature { .. })
  ));

  let detached = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("plugin".to_owned()), None).unwrap();
  std::fs::write(&sig_path, encode_wasm_envelope(&detached).unwrap()).unwrap();

  let sidecar_async = loader
    .compile(
      cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)),
      cordis_package_wasm::CompileOptions { manifest: Some(default_manifest.clone()), skip_if_digest: None, ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .expect("default manifest with bound detached sidecar must succeed")
    .expect("forced compile must return Some");
  assert_eq!(sidecar_async.digest(), digest);
  assert_eq!(sidecar_async.signer_key_id(), Some(expected_key_id));

  let err = loader
    .compile(
      cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)),
      cordis_package_wasm::CompileOptions { manifest: Some(unsigned_manifest.clone()), skip_if_digest: None, ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .err()
    .expect("unsigned manifest with policy overrides must reject");
  assert!(matches!(err, WasmHostError::UnsignedPluginRejected { .. }));

  std::fs::remove_file(&sig_path).unwrap();
  let manifest_sig = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some(unsigned_manifest.name.clone()), Some(&unsigned_manifest)).unwrap();
  let signed_manifest = unsigned_manifest.clone().with_signature(manifest_sig);

  let compiled_async = loader
    .compile(
      cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)),
      cordis_package_wasm::CompileOptions { manifest: Some(signed_manifest.clone()), skip_if_digest: None, ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .expect("manifest-bound signature must succeed")
    .expect("forced compile must return Some");
  assert_eq!(compiled_async.digest(), digest);
  assert_eq!(compiled_async.signer_key_id(), Some(expected_key_id));

  let tampered_manifest = signed_manifest.with_allowed_events(["evt:a", "evt:escalated"]);
  assert!(matches!(
    loader
      .compile(
        cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)),
        cordis_package_wasm::CompileOptions { manifest: Some(tampered_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() }
      )
      .await
      .map(|o| o.unwrap()),
    Err(WasmHostError::IntegrityMismatch { .. })
  ));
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

  loader
    .compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&real_wasm)), cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .expect("regular .wasm file must compile");
  assert!(
    loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&dir_as_wasm)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).is_err(),
    "directory must be rejected"
  );

  #[cfg(unix)]
  {
    let link_wasm = dir.join("symlink.wasm");
    std::os::unix::fs::symlink(&real_wasm, &link_wasm).unwrap();
    assert!(
      loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&link_wasm)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).is_err(),
      "symlinked .wasm must be rejected by O_NOFOLLOW"
    );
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
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("big-return").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let observer = WasmPluginObserver::new();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::default(), manifest: None, observer: Some(observer.clone()) }).unwrap();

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

  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("dispose-sub-test").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let observer = WasmPluginObserver::new();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::default(), manifest: None, observer: Some(observer.clone()) }).unwrap();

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
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("schema-fail-closed").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();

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
  let comp_bad = loader.into_component(compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(schema_manifest.clone()), observer: None }).unwrap();
  let fiber_bad = ctx.components().use_component_with(comp_bad, Arc::new(WasmPluginConfig::from_raw(malformed_bytes.clone())), FiberOptions::default()).unwrap();
  assert_ne!(fiber_bad.settle().await, FiberSnapshot::Active, "undecodable postcard config bytes must fail config_schema validation");

  // 2. Valid ConfigValue payload succeeds against config_schema.
  let obs_val = WasmPluginObserver::new();
  let comp_val =
    loader.into_component(compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(schema_manifest.clone()), observer: Some(obs_val.clone()) }).unwrap();
  let valid_cfg = ConfigValue::object(vec![("token".to_owned(), ConfigValue::String("secret".to_owned())), ("retries".to_owned(), ConfigValue::Int(2))]);
  let fiber_val = ctx.components().use_component_with(comp_val, Arc::new(WasmPluginConfig::from_value(&valid_cfg).unwrap()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_val.settle().await, FiberSnapshot::Active);
  assert_eq!(obs_val.latest_handle().unwrap().call_service_bytes("s", "m", &[]).await.unwrap(), b"ok");
  fiber_val.dispose().await.unwrap();

  // 3. Valid Vec<WasmConfigEntry> payload succeeds against config_schema.
  let obs_entries = WasmPluginObserver::new();
  let comp_entries = loader
    .into_component(compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(schema_manifest.clone()), observer: Some(obs_entries.clone()) })
    .unwrap();
  let entries = vec![
    WasmConfigEntry { key: "token".to_owned(), value: WasmConfigValue::String("secret".to_owned()), nodes: Vec::new() },
    WasmConfigEntry { key: "retries".to_owned(), value: WasmConfigValue::Int(5), nodes: Vec::new() },
  ];
  let fiber_entries = ctx.components().use_component_with(comp_entries, Arc::new(WasmPluginConfig::from_entries(&entries).unwrap()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_entries.settle().await, FiberSnapshot::Active);
  assert_eq!(obs_entries.latest_handle().unwrap().call_service_bytes("s", "m", &[]).await.unwrap(), b"ok");
  fiber_entries.dispose().await.unwrap();

  // 4. Empty config bytes still succeed against optional-only config_schema.
  let comp_empty = loader.into_component(compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(schema_manifest.clone()), observer: None }).unwrap();
  let fiber_empty = ctx.components().use_component_with(comp_empty, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_empty.settle().await, FiberSnapshot::Active);
  fiber_empty.dispose().await.unwrap();

  // 5. Plugins without config_schema continue to accept arbitrary raw config bytes.
  let comp_no_schema =
    loader.into_component(compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(no_schema_manifest.clone()), observer: None }).unwrap();
  let fiber_no_schema = ctx.components().use_component_with(comp_no_schema, Arc::new(WasmPluginConfig::from_raw(malformed_bytes)), FiberOptions::default()).unwrap();
  assert_eq!(fiber_no_schema.settle().await, FiberSnapshot::Active);
  fiber_no_schema.dispose().await.unwrap();

  // 6. Vec<WasmConfigEntry> payloads containing empty-key Object, unknown fields under strict: true,
  //    wrong field types, or duplicate keys are rejected before guest.apply runs.
  use cordis_package_wasm::WasmConfigField;
  let rejected_entry_payloads: [(&str, Vec<WasmConfigEntry>); 4] = [
    (
      "empty-key Object",
      vec![WasmConfigEntry {
        key: String::new(),
        value: WasmConfigValue::Object(vec![WasmConfigField { key: "token".to_owned(), node: 0 }]),
        nodes: vec![WasmConfigValue::String("secret".to_owned())],
      }],
    ),
    (
      "unknown field under strict: true",
      vec![
        WasmConfigEntry { key: "token".to_owned(), value: WasmConfigValue::String("secret".to_owned()), nodes: Vec::new() },
        WasmConfigEntry { key: "extra".to_owned(), value: WasmConfigValue::Bool(true), nodes: Vec::new() },
      ],
    ),
    ("wrong field type", vec![WasmConfigEntry { key: "retries".to_owned(), value: WasmConfigValue::String("not-an-int".to_owned()), nodes: Vec::new() }]),
    (
      "duplicate keys",
      vec![
        WasmConfigEntry { key: "token".to_owned(), value: WasmConfigValue::String("a".to_owned()), nodes: Vec::new() },
        WasmConfigEntry { key: "token".to_owned(), value: WasmConfigValue::String("b".to_owned()), nodes: Vec::new() },
      ],
    ),
  ];
  for (label, bad_entries) in rejected_entry_payloads {
    let comp = loader.into_component(compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(schema_manifest.clone()), observer: None }).unwrap();
    let cfg = Arc::new(WasmPluginConfig::from_entries(&bad_entries).unwrap());
    let fiber = ctx.components().use_component_with(comp, cfg, FiberOptions::default()).unwrap();
    assert_ne!(fiber.settle().await, FiberSnapshot::Active, "Vec<WasmConfigEntry> payload with {label} must fail validate_manifest_config_bytes");
  }
}

// ---------------------------------------------------------------------------
// C2: into_component_with_manifest enforces expected_blake3 (fresh & cached)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn c2_into_component_with_manifest_enforces_expected_blake3_including_cached_plugins() {
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let wasm = common::build_static_plugin_wasm(b"init", b"blake3-ok");
  let expected_digest = blake3_hash(&wasm);
  let expected_blake3 = expected_digest.to_hex();
  let wrong_blake3 = "0".repeat(64);

  // Compile once (cache miss) and again (LRU cache hit) to verify both paths carry digest.
  let compiled_fresh =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: "blake3-plugin".into(), bytes: wasm.clone() }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let compiled_cached =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: "blake3-plugin".into(), bytes: wasm }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  assert_eq!(loader.compile_count(), 1, "second compile must hit the LRU component cache");
  assert!(compiled_cached.same_pre(&compiled_fresh));
  assert_eq!(compiled_fresh.digest(), expected_digest);
  assert_eq!(compiled_cached.digest(), expected_digest);

  for (label, compiled) in [("fresh", compiled_fresh), ("cached", compiled_cached)] {
    // 1. Mismatched expected_blake3 fails with DigestMismatch and records wasm.rejected.
    let mismatch_manifest = WasmPluginManifest::new("blake3-plugin").with_expected_blake3(wrong_blake3.clone());
    let ledger_before = loader.ledger_len();
    let err = loader
      .into_component(compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(mismatch_manifest.clone()), observer: None })
      .err()
      .unwrap_or_else(|| panic!("{label}: mismatched expected_blake3 must fail"));
    match err {
      WasmHostError::DigestMismatch { expected, actual } => {
        assert_eq!(expected, cordis_integrity::Blake3Hash::ZERO);
        assert_eq!(actual, expected_digest);
      }
      other => panic!("{label}: expected DigestMismatch, got {other:?}"),
    }
    assert_eq!(loader.ledger_len(), ledger_before + 1);
    assert_eq!(loader.ledger_snapshot().iter().next_back().unwrap().kind, "wasm.rejected");
    assert!(loader.verify_ledger().is_ok());

    // 2. Malformed expected_blake3 fails with InvalidManifest (preserving parse_blake3_hex semantics).
    for bad_hex in ["not-hex", "blake3:zzzz", "deadbeef"] {
      let malformed_manifest = WasmPluginManifest::new("blake3-plugin").with_expected_blake3(bad_hex);
      let err = loader
        .into_component(compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(malformed_manifest.clone()), observer: None })
        .err()
        .unwrap_or_else(|| panic!("{label}: malformed expected_blake3 {bad_hex:?} must fail"));
      match err {
        WasmHostError::InvalidManifest(msg) => {
          assert!(msg.contains("invalid expected_blake3"), "unexpected error message for {bad_hex:?}: {msg}");
        }
        other => panic!("{label}: expected InvalidManifest for {bad_hex:?}, got {other:?}"),
      }
    }

    // 3. Matching expected_blake3 (plain, uppercase, and blake3:-prefixed) succeeds and runs.
    let ctx = Context::new();
    for matching_hex in [expected_blake3.clone(), expected_blake3.to_uppercase(), format!("blake3:{expected_blake3}")] {
      let ok_manifest = WasmPluginManifest::new("blake3-plugin").with_expected_blake3(matching_hex);
      let obs = WasmPluginObserver::new();
      let comp =
        loader.into_component(compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(ok_manifest.clone()), observer: Some(obs.clone()) }).unwrap();
      let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
      assert_eq!(fiber.settle().await, FiberSnapshot::Active);
      assert_eq!(obs.latest_handle().unwrap().call_service_bytes("s", "m", &[]).await.unwrap(), b"blake3-ok");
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
  let trust_store = TrustStore::new().with_key(kp.public_key().clone());
  let envelope = sign_wasm_artifact(kp.secret_key(), b"small", Some("oversized-signed".to_owned()), None).expect("sign envelope");

  let strict_loader = WasmPluginLoader::new(WasmResourceLimits { max_wasm_module_bytes: max_bytes, ..WasmResourceLimits::default() })
    .expect("create strict loader")
    .with_trust_policy(WasmTrustPolicy::Strict)
    .with_trust_store(trust_store);

  let manifest = WasmPluginManifest::new("oversized-manifest");

  let err = strict_loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("oversized-async").into(), bytes: (oversized.clone()) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .err()
    .expect("compile_bytes_async must reject oversized slice");
  assert_compile_payload_too_large(err, "oversized-async", oversized.len(), max_bytes);

  let err = strict_loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: ("oversized-signed").into(), bytes: (oversized.clone()) },
      cordis_package_wasm::CompileOptions { envelope: Some((envelope).clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .err()
    .expect("compile_signed_bytes_async must reject oversized slice");
  assert_compile_payload_too_large(err, "oversized-signed", oversized.len(), max_bytes);

  let err = strict_loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: manifest.name.clone(), bytes: (oversized.clone()) },
      cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .err()
    .expect("compile_bytes_with_manifest_async must reject oversized slice");
  assert_compile_payload_too_large(err, "oversized-manifest", oversized.len(), max_bytes);

  assert_eq!(strict_loader.compile_count(), 0, "oversized bytes must never reach compilation");
  assert_eq!(strict_loader.ledger_len(), 0, "oversized bytes must be rejected before hashing or recording ledger events");

  let ok_loader = WasmPluginLoader::new(WasmResourceLimits { max_wasm_module_bytes: valid_bytes.len(), ..WasmResourceLimits::default() })
    .expect("create ok loader")
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  assert!(
    ok_loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("exact-fit").into(), bytes: (valid_bytes) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).is_ok()
  );
}

#[test]
fn trust_store_load_from_path_enforces_file_size_symlink_and_dir_entry_bounds() {
  let dir = common::TempDir::new("hardening-trust-bounds");

  let oversized_single = dir.join("oversized.pk");
  let oversized_len = TrustStore::DEFAULT_MAX_TRUST_STORE_FILE_BYTES + 1;
  std::fs::write(&oversized_single, vec![0x55u8; oversized_len]).unwrap();

  let err = TrustStore::load_from_path(&oversized_single).expect_err("oversized single trust key file must be rejected");
  assert!(matches!(
    err,
    IntegrityError::LimitExceeded { limit, actual, .. }
      if limit == TrustStore::DEFAULT_MAX_TRUST_STORE_FILE_BYTES && actual == oversized_len
  ));

  let dir_oversized = dir.join("dir-with-oversized");
  std::fs::create_dir_all(&dir_oversized).unwrap();
  std::fs::write(dir_oversized.join("bad.pub"), vec![0x77u8; oversized_len]).unwrap();
  let err = TrustStore::load_from_path(&dir_oversized).expect_err("oversized key file in directory must be rejected");
  assert!(matches!(
    err,
    IntegrityError::LimitExceeded { limit, actual, .. }
      if limit == TrustStore::DEFAULT_MAX_TRUST_STORE_FILE_BYTES && actual == oversized_len
  ));

  let dir_too_many = dir.join("dir-too-many");
  std::fs::create_dir_all(&dir_too_many).unwrap();
  for i in 0..=TrustStore::DEFAULT_MAX_TRUST_STORE_DIR_FILES {
    std::fs::write(dir_too_many.join(format!("entry-{i:04}.txt")), b"x").unwrap();
  }
  let err = TrustStore::load_from_path(&dir_too_many).expect_err("directory exceeding max entries must be rejected");
  assert!(matches!(err, IntegrityError::LimitExceeded { limit, .. } if limit == TrustStore::DEFAULT_MAX_TRUST_STORE_DIR_FILES));

  #[cfg(unix)]
  {
    let kp = MlDsa65Keypair::from_seed(&[0x19u8; ML_DSA_65_SEED_LEN]);
    let real_key = dir.join("real.pub");
    std::fs::write(&real_key, kp.public_key().to_bytes()).unwrap();

    let sym_single = dir.join("link.pub");
    std::os::unix::fs::symlink(&real_key, &sym_single).unwrap();
    let err = TrustStore::load_from_path(&sym_single).expect_err("symlinked single trust file must be rejected");
    assert!(matches!(err, IntegrityError::Io { .. }));

    let dir_with_symlink = dir.join("dir-with-symlink");
    std::fs::create_dir_all(&dir_with_symlink).unwrap();
    std::os::unix::fs::symlink(&real_key, dir_with_symlink.join("evil.pub")).unwrap();
    let err = TrustStore::load_from_path(&dir_with_symlink).expect_err("symlinked key inside directory must be rejected");
    assert!(matches!(err, IntegrityError::Io { .. }));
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
  let plugin_sig = cordis_package_wasm::wasm_signature_sidecar_path(&plugin_wasm);
  std::fs::write(&plugin_wasm, &wasm_bytes).unwrap();
  let good_env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("good".to_owned()), None).unwrap();
  std::fs::write(&plugin_sig, encode_wasm_envelope(&good_env).unwrap()).unwrap();

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trusted_key(kp.public_key().clone()).with_module_root(&sym_root);

  // 1. Loading .wasm + .wasm.sig through a symlinked ancestor above module_root succeeds (absolute & relative).
  let sym_plugin_path = sym_root.join("plugins").join("good.wasm");
  loader
    .compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&sym_plugin_path)), cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .expect("absolute path through symlinked ancestor above module_root must succeed");
  loader
    .compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from("plugins/good.wasm")), cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .expect("relative path inside module_root under symlinked ancestor must succeed");

  // 2. Symlinked .wasm inside module_root fails closed.
  let sym_wasm = real_sub.join("link.wasm");
  symlink(&plugin_wasm, &sym_wasm).unwrap();
  let sym_wasm_env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("link".to_owned()), None).unwrap();
  std::fs::write(cordis_package_wasm::wasm_signature_sidecar_path(&sym_wasm), encode_wasm_envelope(&sym_wasm_env).unwrap()).unwrap();
  assert!(
    matches!(
      loader.compile(cordis_package_wasm::WasmSource::File(sym_root.join("plugins/link.wasm")), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()),
      Err(WasmHostError::CapabilityDenied(_))
    ),
    "symlinked .wasm inside module_root must fail closed"
  );

  // 3. Symlinked .wasm.sig inside module_root pointing to another valid .wasm.sig inside module_root fails closed.
  let target_sig_wasm = real_sub.join("siglink.wasm");
  std::fs::write(&target_sig_wasm, &wasm_bytes).unwrap();
  let other_sig = real_sub.join("real-target.wasm.sig");
  let siglink_env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("siglink".to_owned()), None).unwrap();
  std::fs::write(&other_sig, encode_wasm_envelope(&siglink_env).unwrap()).unwrap();
  symlink(&other_sig, cordis_package_wasm::wasm_signature_sidecar_path(&target_sig_wasm)).unwrap();
  assert!(
    matches!(
      loader.compile(cordis_package_wasm::WasmSource::File(sym_root.join("plugins/siglink.wasm")), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()),
      Err(WasmHostError::CapabilityDenied(_))
    ),
    "symlinked .wasm.sig inside module_root must fail closed even when target is inside module_root"
  );

  // 4. Symlinked intermediate subdirectory inside module_root fails closed.
  let sym_sub = real_root.join("sym-plugins");
  symlink(&real_sub, &sym_sub).unwrap();
  assert!(
    matches!(
      loader.compile(cordis_package_wasm::WasmSource::File(sym_root.join("sym-plugins/good.wasm")), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()),
      Err(WasmHostError::CapabilityDenied(_))
    ),
    "symlinked subdirectory inside module_root must fail closed"
  );
  assert!(
    matches!(
      loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from("sym-plugins/good.wasm")), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()),
      Err(WasmHostError::CapabilityDenied(_))
    ),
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
  loader
    .compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&via_sym)), cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .expect("unconfined compile_file_async through symlinked ancestor must succeed");
  loader
    .compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&via_parent_seg)), cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .expect("unconfined compile_file_async through ../ parent segment must succeed");

  let (_, m1) = load_wasm_sidecar_manifest(&via_sym).expect("load_wasm_sidecar_manifest through symlinked ancestor must succeed").expect("sidecar present");
  assert_eq!(m1.name, "sidecar-plugin");
  let (_, m2) = load_wasm_sidecar_manifest(&via_parent_seg).expect("load_wasm_sidecar_manifest through ../ parent segment must succeed").expect("sidecar present");
  assert_eq!(m2.name, "sidecar-plugin");

  // Symlinked leaves must still fail closed.
  let leaf_wasm_link = real_parent.join("leaf-link.wasm");
  symlink(&real_wasm, &leaf_wasm_link).unwrap();
  assert!(
    loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&leaf_wasm_link)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).is_err(),
    "unconfined compile_file_async must reject symlinked .wasm leaf"
  );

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
  let key_store = TrustStore::new().with_key(kp.public_key().clone());
  let key_bytes = key_store.to_postcard().unwrap();

  let single_key = real_parent.join("trusted.trust.postcard");
  std::fs::write(&single_key, &key_bytes).unwrap();
  let dir_key = trust_dir.join("k1.trust.postcard");
  std::fs::write(&dir_key, &key_bytes).unwrap();

  // Canonical real key file and key directory both load cleanly.
  let loaded_single = TrustStore::load_from_path(&single_key).expect("canonical single trust key must load");
  assert!(loaded_single.get(&kp.public_key().key_id()).is_some());

  let loaded_dir = TrustStore::load_from_path(&trust_dir).expect("canonical trust key directory must load");
  assert!(loaded_dir.get(&kp.public_key().key_id()).is_some());

  // Symlinked ancestor components fail closed for both single files and directories.
  let err_sym_single = TrustStore::load_from_path(&sym_parent.join("trusted.trust.postcard")).expect_err("single trust key under symlinked ancestor must fail");
  assert!(matches!(err_sym_single, IntegrityError::Io { .. }));

  let err_sym_dir = TrustStore::load_from_path(&sym_parent.join("keys")).expect_err("trust key directory under symlinked ancestor must fail");
  assert!(matches!(err_sym_dir, IntegrityError::Io { .. }));

  // Symlinked key file inside the real trust directory also fails closed.
  symlink(&single_key, trust_dir.join("evil.trust.postcard")).unwrap();
  let err = TrustStore::load_from_path(&trust_dir).expect_err("symlinked key inside trust directory must fail");
  assert!(matches!(err, IntegrityError::Io { .. }));
}

// ---------------------------------------------------------------------------
// Manifest capability clamping, fs_root intersection, single-shot config
// validation, and host import string bounds
// ---------------------------------------------------------------------------

fn build_provide_plugin_wasm(service: &str) -> Vec<u8> {
  let svc_hex = common::escape_wat_bytes(service.as_bytes());
  let svc_len = service.len();
  let bump = (2048 + svc_len + 64).max(4096);
  let wat = format!(
    r#"(component
  (import "cordis:plugin/host@1.0.0" (instance $host
    (export "provide" (func (param "service" string) (result (result (error string)))))
  ))
  (core module $mem_mod
    (memory (export "memory") 2)
    (global $bump (mut i32) (i32.const {bump}))
    (func (export "realloc") (param $o i32) (param $os i32) (param $a i32) (param $n i32) (result i32)
      (local $p i32) (local $m i32)
      (local.set $m (i32.sub (local.get $a) (i32.const 1)))
      (local.set $p (i32.and (i32.add (global.get $bump) (local.get $m)) (i32.xor (local.get $m) (i32.const -1))))
      (global.set $bump (i32.add (local.get $p) (local.get $n)))
      (local.get $p)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))
  (alias export $host "provide" (func $host_provide))
  (core func $core_host_provide (canon lower (func $host_provide) (memory $memory) (realloc $realloc)))
  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "host_provide" (func $host_provide (param i32 i32 i32)))
    (data (i32.const 1024) "{svc_hex}")
    (func (export "apply") (param i32 i32) (result i32)
      (call $host_provide (i32.const 1024) (i32.const {svc_len}) (i32.const 256))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0)) (i32.store (i32.const 264) (i32.const 0)) (i32.const 256))
    (func (export "dispose"))
  )
  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance (export "memory" (memory $memory)) (export "host_provide" (func $core_host_provide))))
  ))
  {lifts}
)"#,
    lifts = common::GUEST_LIFTS_AND_EXPORT_WAT,
  );
  wat::parse_str(&wat).expect("provide plugin WAT")
}

fn build_log_plugin_wasm(message: &str) -> Vec<u8> {
  let msg_hex = common::escape_wat_bytes(message.as_bytes());
  let msg_len = message.len();
  let bump = (2048 + msg_len + 64).max(4096);
  let wat = format!(
    r#"(component
  (import "cordis:plugin/host@1.0.0" (instance $host
    (type $level' (enum "trace" "debug" "info" "warn" "error"))
    (export "level" (type $level (eq $level')))
    (export "log" (func (param "level" $level) (param "message" string)))
  ))
  (core module $mem_mod
    (memory (export "memory") 2)
    (global $bump (mut i32) (i32.const {bump}))
    (func (export "realloc") (param $o i32) (param $os i32) (param $a i32) (param $n i32) (result i32)
      (local $p i32) (local $m i32)
      (local.set $m (i32.sub (local.get $a) (i32.const 1)))
      (local.set $p (i32.and (i32.add (global.get $bump) (local.get $m)) (i32.xor (local.get $m) (i32.const -1))))
      (global.set $bump (i32.add (local.get $p) (local.get $n)))
      (local.get $p)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))
  (alias export $host "log" (func $host_log))
  (core func $core_host_log (canon lower (func $host_log) (memory $memory) (realloc $realloc)))
  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "host_log" (func $host_log (param i32 i32 i32)))
    (data (i32.const 1024) "{msg_hex}")
    (func (export "apply") (param i32 i32) (result i32)
      (call $host_log (i32.const 2) (i32.const 1024) (i32.const {msg_len}))
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0)) (i32.store (i32.const 264) (i32.const 0)) (i32.const 256))
    (func (export "dispose"))
  )
  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance (export "memory" (memory $memory)) (export "host_log" (func $core_host_log))))
  ))
  {lifts}
)"#,
    lifts = common::GUEST_LIFTS_AND_EXPORT_WAT,
  );
  wat::parse_str(&wat).expect("log plugin WAT")
}

#[tokio::test]
async fn manifest_capability_clamping_enforces_loader_ceilings_across_all_capabilities() {
  use cordis_package_wasm::{OutboundHostMatcher, WasmCapabilitySet, WasmRpcService};
  use std::sync::atomic::{AtomicBool, Ordering};
  use url::Url;

  // 1. Direct OutboundHostMatcher::clamp_to and WasmCapabilitySet::clamp_to checks.
  let m_exact = OutboundHostMatcher::compile(["api.example.com", "evil.org"]).unwrap();
  let m_wild = OutboundHostMatcher::compile(["https://*.example.com"]).unwrap();
  let clamped_host = m_exact.clamp_to(&m_wild);
  assert!(clamped_host.is_allowed(&Url::parse("https://api.example.com/v1").unwrap()));
  assert!(!clamped_host.is_allowed(&Url::parse("http://api.example.com/v1").unwrap()));
  assert!(!clamped_host.is_allowed(&Url::parse("https://other.example.com/v1").unwrap()));
  assert!(!clamped_host.is_allowed(&Url::parse("https://evil.org/").unwrap()));
  assert!(m_exact.clamp_to(&OutboundHostMatcher::empty()).is_empty());

  let m_sub = OutboundHostMatcher::compile(["*.sub.example.com"]).unwrap();
  let m_top = OutboundHostMatcher::compile(["*.example.com"]).unwrap();
  let chained = m_top.clamp_to(&m_sub).clamp_to(&OutboundHostMatcher::compile(["https://a.sub.example.com:8443"]).unwrap());
  assert!(chained.is_allowed(&Url::parse("https://a.sub.example.com:8443/ok").unwrap()));
  assert!(!chained.is_allowed(&Url::parse("https://a.sub.example.com/no").unwrap()));
  assert!(!chained.is_allowed(&Url::parse("https://b.sub.example.com:8443/no").unwrap()));

  let empty_caps = WasmCapabilitySet::deny_all();
  let broad_caps = WasmCapabilitySet::deny_all()
    .with_allowed_events(["e1"])
    .with_allowed_env(["K1"])
    .with_allowed_kv_stores(["s1"])
    .with_allowed_variables(["v1"])
    .with_allowed_provides(["p1"])
    .with_allowed_outbound_hosts(["api.example.com"])
    .unwrap();
  let zero = broad_caps.clamp_to(&empty_caps);
  assert!(zero.allowed_events().is_empty());
  assert!(zero.allowed_env().is_empty());
  assert!(zero.allowed_kv_stores().is_empty());
  assert!(zero.allowed_variables().is_empty());
  assert!(zero.allowed_provides().is_empty());
  assert!(zero.allowed_outbound_hosts().is_empty());

  // 2. Real Wasmtime execution with loader ceilings vs over-privileged manifest.
  let loader = WasmPluginLoader::with_defaults()
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_inject(["cap_probe"])
    .with_allowed_events(["evt:shared", "evt:loader_only"])
    .with_allowed_env(["ENV_SHARED", "ENV_LOADER"])
    .with_allowed_kv_stores(["kv_shared", "kv_loader"])
    .with_allowed_variables(["var_shared", "var_loader"])
    .with_allowed_provides(["svc_shared", "svc_loader"])
    .with_allowed_outbound_hosts(["https://*.example.com"])
    .unwrap();

  let manifest = WasmPluginManifest::new("clamped-plugin")
    .with_inject(["cap_probe"])
    .with_allowed_events(["evt:shared", "evt:escalated"])
    .with_allowed_env(["ENV_SHARED", "ENV_ESCALATED"])
    .with_allowed_kv_stores(["kv_shared", "kv_escalated"])
    .with_allowed_variables(["var_shared", "var_escalated"])
    .with_allowed_provides(["svc_shared", "svc_escalated"])
    .with_allowed_outbound_hosts(["api.example.com", "evil.org"]);

  let probed = Arc::new(AtomicBool::new(false));
  let probed_cb = Arc::clone(&probed);
  let ctx = Context::new();
  ctx
    .provide_named(
      "cap_probe",
      Arc::new(WasmRpcService::new_sync_with_context("cap_probe", move |caller, _method, _payload| {
        assert!(caller.check_event_capability("evt:shared").is_ok());
        assert!(caller.check_event_capability("evt:escalated").is_err());
        assert!(caller.check_event_capability("evt:loader_only").is_err());

        assert!(caller.check_env_key("ENV_SHARED").is_ok());
        assert!(caller.check_env_key("ENV_ESCALATED").is_err());
        assert!(caller.check_env_key("ENV_LOADER").is_err());

        assert!(caller.check_kv_store("kv_shared").is_ok());
        assert!(caller.check_kv_store("kv_escalated").is_err());
        assert!(caller.check_kv_store("kv_loader").is_err());

        assert!(caller.check_variable("var_shared").is_ok());
        assert!(caller.check_variable("var_escalated").is_err());
        assert!(caller.check_variable("var_loader").is_err());

        assert!(caller.check_outbound_host(&Url::parse("https://api.example.com/ok").unwrap()).is_ok());
        assert!(caller.check_outbound_host(&Url::parse("http://api.example.com/no").unwrap()).is_err());
        assert!(caller.check_outbound_host(&Url::parse("https://other.example.com/no").unwrap()).is_err());
        assert!(caller.check_outbound_host(&Url::parse("https://evil.org/no").unwrap()).is_err());

        probed_cb.store(true, Ordering::SeqCst);
        Ok(Vec::new())
      })),
    )
    .unwrap();

  let probe_wasm = common::build_service_calling_plugin_wasm("cap_probe", "check", None);
  let comp = loader
    .into_component(
      loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: manifest.name.clone(), bytes: (probe_wasm) },
          cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest.clone()), observer: None },
    )
    .unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  assert!(probed.load(Ordering::SeqCst));
  fiber.dispose().await.unwrap();

  // Event subscribe: shared succeeds, escalated fails with capability denial.
  let sub_ok_wasm = common::build_event_pubsub_plugin_wasm("evt:shared", "cap_probe");
  let sub_ok = loader
    .into_component(
      loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: manifest.name.clone(), bytes: (sub_ok_wasm) },
          cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest.clone()), observer: None },
    )
    .unwrap();
  let f_sub_ok = ctx.components().use_component_with(sub_ok, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(f_sub_ok.settle().await, FiberSnapshot::Active);
  f_sub_ok.dispose().await.unwrap();

  let sub_bad_wasm = common::build_event_pubsub_plugin_wasm("evt:escalated", "cap_probe");
  let sub_bad = loader
    .into_component(
      loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: manifest.name.clone(), bytes: (sub_bad_wasm) },
          cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest.clone()), observer: None },
    )
    .unwrap();
  let f_sub_bad = ctx.components().use_component_with(sub_bad, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert!(matches!(f_sub_bad.settle().await, FiberSnapshot::Failed { reason } if reason.contains("capability denied")));

  // Service provide: shared succeeds, escalated fails with capability denial.
  let prov_ok_wasm = build_provide_plugin_wasm("svc_shared");
  let prov_ok = loader
    .into_component(
      loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: manifest.name.clone(), bytes: (prov_ok_wasm) },
          cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest.clone()), observer: None },
    )
    .unwrap();
  let f_prov_ok = ctx.components().use_component_with(prov_ok, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(f_prov_ok.settle().await, FiberSnapshot::Active);
  f_prov_ok.dispose().await.unwrap();

  let prov_bad_wasm = build_provide_plugin_wasm("svc_escalated");
  let prov_bad = loader
    .into_component(
      loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: manifest.name.clone(), bytes: (prov_bad_wasm) },
          cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest.clone()), observer: None },
    )
    .unwrap();
  let f_prov_bad = ctx.components().use_component_with(prov_bad, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert!(matches!(f_prov_bad.settle().await, FiberSnapshot::Failed { reason } if reason.contains("capability denied")));
}

#[tokio::test]
async fn manifest_fs_root_intersection_handles_none_disjoint_and_subpath_narrowing() {
  use cordis_package_wasm::WasmRpcService;
  use std::sync::Mutex;

  // Loader with no fs_root always resolves to None (while still rejecting invalid manifest paths).
  let no_root_loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_inject(["fs_probe"]);
  assert_eq!(no_root_loader.resolve_manifest_fs_root(&WasmPluginManifest::new("p")).unwrap(), None);
  assert_eq!(no_root_loader.resolve_manifest_fs_root(&WasmPluginManifest::new("p").with_fs_root("data/sub")).unwrap(), None);
  assert!(no_root_loader.resolve_manifest_fs_root(&WasmPluginManifest::new("p").with_fs_root("../escape")).is_err());

  // Loader with fs_root = "data" intersects with manifest fs_root; omitted manifest fs_root opts out (None).
  let data_loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_inject(["fs_probe"]).with_fs_root("./data/").unwrap();
  assert_eq!(data_loader.resolve_manifest_fs_root(&WasmPluginManifest::new("p")).unwrap(), None);
  assert_eq!(data_loader.resolve_manifest_fs_root(&WasmPluginManifest::new("p").with_fs_root("data//sub/.")).unwrap().as_deref(), Some("data/sub"));
  assert_eq!(data_loader.resolve_manifest_fs_root(&WasmPluginManifest::new("p").with_fs_root("other/sub")).unwrap(), None);
  assert_eq!(data_loader.resolve_manifest_fs_root(&WasmPluginManifest::new("p").with_fs_root("data2")).unwrap(), None);

  // Narrower loader sub-path wins over broader manifest path.
  let sub_loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_fs_root("data/sub").unwrap();
  assert_eq!(sub_loader.resolve_manifest_fs_root(&WasmPluginManifest::new("p").with_fs_root("data")).unwrap().as_deref(), Some("data/sub"));
  assert_eq!(sub_loader.resolve_manifest_fs_root(&WasmPluginManifest::new("p").with_fs_root("data/other")).unwrap(), None);

  // Dot root "." must be rejected as an unconfined workspace root.
  assert!(
    matches!(WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_fs_root("."), Err(WasmHostError::CapabilityDenied(_))),
    "loader must reject unconfined workspace root '.'"
  );

  // Real Wasmtime verification of caller.fs_root() across narrowed, disjoint, and unconfigured loader.
  let observed = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
  let observed_cb = Arc::clone(&observed);
  let ctx = Context::new();
  ctx
    .provide_named(
      "fs_probe",
      Arc::new(WasmRpcService::new_sync_with_context("fs_probe", move |caller, _m, _p| {
        observed_cb.lock().unwrap().push(caller.fs_root().map(str::to_owned));
        Ok(Vec::new())
      })),
    )
    .unwrap();

  let wasm = common::build_service_calling_plugin_wasm("fs_probe", "check", None);
  for (loader, manifest) in [
    (&data_loader, WasmPluginManifest::new("narrow").with_inject(["fs_probe"]).with_fs_root("data/sub")),
    (&data_loader, WasmPluginManifest::new("omitted").with_inject(["fs_probe"])),
    (&data_loader, WasmPluginManifest::new("disjoint").with_inject(["fs_probe"]).with_fs_root("other")),
    (&no_root_loader, WasmPluginManifest::new("no-loader-root").with_inject(["fs_probe"]).with_fs_root("data/sub")),
  ] {
    let comp = loader
      .into_component(
        loader
          .compile(
            cordis_package_wasm::WasmSource::Bytes { name: manifest.name.clone(), bytes: (wasm.clone()) },
            cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
          )
          .await
          .map(|o| o.unwrap())
          .unwrap(),
        cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest.clone()), observer: None },
      )
      .unwrap();
    let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    fiber.dispose().await.unwrap();
  }
  assert_eq!(*observed.lock().unwrap(), vec![Some("data/sub".to_owned()), None, None, None]);
}

#[tokio::test]
async fn config_schema_validates_once_at_activation_and_scales_pooled_instances() {
  use cordis_package_wasm::WasmRpcService;
  use std::sync::atomic::{AtomicUsize, Ordering};

  let schema = WasmConfigSchema::new().with_field("token", WasmConfigFieldType::String, true);
  let limits = WasmResourceLimits { max_concurrent_instances: 3, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_inject(["pool_probe"]);
  let manifest = WasmPluginManifest::new("pooled-schema-plugin").with_inject(["pool_probe"]).with_config_schema(schema);

  let apply_calls = Arc::new(AtomicUsize::new(0));
  let apply_calls_cb = Arc::clone(&apply_calls);
  let barrier = Arc::new(tokio::sync::Barrier::new(2));
  let barrier_cb = Arc::clone(&barrier);
  let ctx = Context::new();
  ctx
    .provide_named(
      "pool_probe",
      Arc::new(WasmRpcService::new("pool_probe", move |method, _payload| {
        let apply_calls = Arc::clone(&apply_calls_cb);
        let barrier = Arc::clone(&barrier_cb);
        let is_init = method == "init";
        Box::pin(async move {
          if is_init {
            apply_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
          } else {
            barrier.wait().await;
            Ok(b"ok".to_vec())
          }
        })
      })),
    )
    .unwrap();

  // Plugin that calls pool_probe::init in apply and pool_probe::work in on-call.
  let wasm = {
    let svc_hex = common::escape_wat_bytes(b"pool_probe");
    let wat = format!(
      r#"(component
  (import "cordis:plugin/host@1.0.0" (instance $host
    (export "call" (func (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
  ))
  (core module $mem_mod
    (memory (export "memory") 2)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $o i32) (param $os i32) (param $a i32) (param $n i32) (result i32)
      (local $p i32) (local $m i32)
      (local.set $m (i32.sub (local.get $a) (i32.const 1)))
      (local.set $p (i32.and (i32.add (global.get $bump) (local.get $m)) (i32.xor (local.get $m) (i32.const -1))))
      (global.set $bump (i32.add (local.get $p) (local.get $n)))
      (local.get $p)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))
  (alias export $host "call" (func $host_call))
  (core func $core_host_call (canon lower (func $host_call) (memory $memory) (realloc $realloc)))
  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "host_call" (func $host_call (param i32 i32 i32 i32 i32 i32 i32)))
    (data (i32.const 64) "{svc_hex}")
    (data (i32.const 128) "init")
    (data (i32.const 192) "work")
    (func (export "apply") (param i32 i32) (result i32)
      (call $host_call (i32.const 64) (i32.const 10) (i32.const 128) (i32.const 4) (i32.const 0) (i32.const 0) (i32.const 256))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (call $host_call (i32.const 64) (i32.const 10) (i32.const 192) (i32.const 4) (i32.const 0) (i32.const 0) (i32.const 256))
      (i32.const 256)
    )
    (func (export "dispose"))
  )
  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance (export "memory" (memory $memory)) (export "host_call" (func $core_host_call))))
  ))
  {lifts}
)"#,
      lifts = common::GUEST_LIFTS_AND_EXPORT_WAT,
    );
    wat::parse_str(&wat).expect("pooled schema plugin WAT")
  };

  let compiled = loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: manifest.name.clone(), bytes: (wasm) },
      cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .unwrap();

  // 1. Invalid config fails once in build_component before any WASM instance is instantiated.
  let comp_bad = loader.into_component(compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest.clone()), observer: None }).unwrap();
  let fiber_bad = ctx.components().use_component_with(comp_bad, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert!(matches!(fiber_bad.settle().await, FiberSnapshot::Failed { reason } if reason.contains("token")));
  assert_eq!(apply_calls.load(Ordering::SeqCst), 0, "invalid config must fail before instantiating any WASM instance");

  // 2. Valid config activates and scales out a second pooled instance concurrently.
  let observer = WasmPluginObserver::new();
  let comp_ok = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest.clone()), observer: Some(observer.clone()) }).unwrap();
  let valid_cfg = WasmPluginConfig::from_entries(&[WasmConfigEntry { key: "token".into(), value: WasmConfigValue::String("secret".into()), nodes: Vec::new() }]).unwrap();
  let fiber_ok = ctx.components().use_component_with(comp_ok, Arc::new(valid_cfg), FiberOptions::default()).unwrap();
  assert_eq!(fiber_ok.settle().await, FiberSnapshot::Active);
  assert_eq!(apply_calls.load(Ordering::SeqCst), 1);

  let handle = observer.latest_handle().unwrap();
  let (r1, r2) = tokio::join!(handle.call_service_bytes("svc", "work", &[]), handle.call_service_bytes("svc", "work", &[]));
  assert_eq!(r1.unwrap(), b"ok");
  assert_eq!(r2.unwrap(), b"ok");
  assert_eq!(apply_calls.load(Ordering::SeqCst), 2, "concurrent calls must scale out a second pooled instance");
  fiber_ok.dispose().await.unwrap();
}

#[tokio::test]
async fn host_imports_enforce_string_length_bounds_and_utf8_log_truncation() {
  use cordis_package_wasm::{WasmLogLevel, WasmRpcService};
  use std::sync::Mutex;
  use std::sync::atomic::{AtomicUsize, Ordering};

  let ctx = Context::new();
  let probe_hits = Arc::new(AtomicUsize::new(0));
  let probe_hits_cb = Arc::clone(&probe_hits);
  ctx
    .provide_named(
      "probe",
      Arc::new(WasmRpcService::new_sync("probe", move |_m, _p| {
        probe_hits_cb.fetch_add(1, Ordering::SeqCst);
        Ok(Vec::new())
      })),
    )
    .unwrap();

  // 1. Host::call rejects oversized method (> 256 bytes) before resolving service and without echoing it.
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let long_method = "m".repeat(400);
  let call_wasm = common::build_service_calling_plugin_wasm("probe", &long_method, None);
  let comp = loader
    .into_component(
      loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("oversized-method").into(), bytes: (call_wasm) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["probe"]), ..cordis_package_wasm::ComponentOptions::default() },
    )
    .unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  match fiber.settle().await {
    FiberSnapshot::Failed { reason } => {
      assert!(reason.contains("exceeds maximum allowed 256 bytes"), "unexpected reason: {reason}");
      assert!(!reason.contains(&long_method), "error must not echo unbounded method string");
    }
    other => panic!("expected failure for oversized method, got {other:?}"),
  }
  assert_eq!(probe_hits.load(Ordering::SeqCst), 0, "oversized method must fail before invoking service");

  // 2. Host::call caps method ceiling by max_payload_bytes when smaller than 256.
  let small_loader = WasmPluginLoader::new(WasmResourceLimits { max_payload_bytes: 32, ..WasmResourceLimits::default() }).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let method_40 = "x".repeat(40);
  let small_wasm = common::build_service_calling_plugin_wasm("probe", &method_40, None);
  let comp_small = small_loader
    .into_component(
      small_loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("small-cap-method").into(), bytes: (small_wasm) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["probe"]), ..cordis_package_wasm::ComponentOptions::default() },
    )
    .unwrap();
  let fiber_small = ctx.components().use_component_with(comp_small, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert!(matches!(fiber_small.settle().await, FiberSnapshot::Failed { reason } if reason.contains("exceeds maximum allowed 32 bytes") && !reason.contains(&method_40)));
  assert_eq!(probe_hits.load(Ordering::SeqCst), 0);

  // 3. Oversized service name in Host::call and Host::provide, and oversized topic in Host::subscribe / Host::emit.
  let long_ident = "z".repeat(300);
  let bad_svc_wasm = common::build_service_calling_plugin_wasm(&long_ident, "ok", None);
  let comp_bad_svc = loader
    .into_component(
      loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("oversized-svc").into(), bytes: (bad_svc_wasm) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::default(), ..cordis_package_wasm::ComponentOptions::default() },
    )
    .unwrap();
  let f_bad_svc = ctx.components().use_component_with(comp_bad_svc, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert!(matches!(f_bad_svc.settle().await, FiberSnapshot::Failed { reason } if reason.contains("exceeds maximum allowed 256 bytes") && !reason.contains(&long_ident)));

  let bad_prov_wasm = build_provide_plugin_wasm(&long_ident);
  let comp_bad_prov = loader
    .into_component(
      loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("oversized-prov").into(), bytes: (bad_prov_wasm) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::default(), ..cordis_package_wasm::ComponentOptions::default() },
    )
    .unwrap();
  let f_bad_prov = ctx.components().use_component_with(comp_bad_prov, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert!(matches!(f_bad_prov.settle().await, FiberSnapshot::Failed { reason } if reason.contains("exceeds maximum allowed 256 bytes") && !reason.contains(&long_ident)));

  let bad_sub_wasm = common::build_event_pubsub_plugin_wasm(&long_ident, "probe");
  let comp_bad_sub = loader
    .into_component(
      loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("oversized-sub").into(), bytes: (bad_sub_wasm) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::default(), ..cordis_package_wasm::ComponentOptions::default() },
    )
    .unwrap();
  let f_bad_sub = ctx.components().use_component_with(comp_bad_sub, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert!(matches!(f_bad_sub.settle().await, FiberSnapshot::Failed { reason } if reason.contains("exceeds maximum allowed 256 bytes") && !reason.contains(&long_ident)));

  // 4. Host::log truncates at a valid UTF-8 boundary within max_stdio_line_bytes.min(max_payload_bytes),
  //    and Host::emit logs bounded warning without echoing oversized topic.
  let logs: Arc<Mutex<Vec<(WasmLogLevel, String)>>> = Arc::new(Mutex::new(Vec::new()));
  let logs_cb = Arc::clone(&logs);
  let log_limits = WasmResourceLimits { max_stdio_line_bytes: 16, max_stdio_buffer_bytes: 1024, max_payload_bytes: 1024, ..WasmResourceLimits::default() };
  let log_loader = WasmPluginLoader::new(log_limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_log_sink(Arc::new(move |_plugin, level, msg| {
    logs_cb.lock().unwrap().push((level, msg.to_owned()));
  }));

  // 14 ASCII 'a' bytes + 4-byte emoji '🦀' (bytes 14..18) + "tail": floor_char_boundary(16) == 14.
  let log_wasm = build_log_plugin_wasm("aaaaaaaaaaaaaa🦀tail");
  let comp_log = log_loader
    .into_component(
      log_loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("utf8-log").into(), bytes: (log_wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::default(), ..cordis_package_wasm::ComponentOptions::default() },
    )
    .unwrap();
  let f_log = ctx.components().use_component_with(comp_log, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(f_log.settle().await, FiberSnapshot::Active);
  f_log.dispose().await.unwrap();

  let emit_wasm = common::build_event_emit_plugin_wasm(&long_ident);
  let comp_emit = log_loader
    .into_component(
      log_loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("oversized-emit").into(), bytes: (emit_wasm) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::default(), ..cordis_package_wasm::ComponentOptions::default() },
    )
    .unwrap();
  let f_emit = ctx.components().use_component_with(comp_emit, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(f_emit.settle().await, FiberSnapshot::Active);
  f_emit.dispose().await.unwrap();

  let captured = logs.lock().unwrap();
  assert!(captured.iter().any(|(lvl, msg)| *lvl == WasmLogLevel::Info && msg == "aaaaaaaaaaaaaa"), "expected UTF-8 truncated log line, got: {captured:?}");
  assert!(
    captured.iter().any(|(lvl, msg)| *lvl == WasmLogLevel::Warn && msg.contains("exceeds maximum allowed 256 bytes") && !msg.contains(&long_ident)),
    "expected bounded emit warning without echoing oversized topic, got: {captured:?}"
  );
}

// ---------------------------------------------------------------------------
// P1-1: WASM `allowed_inject` capability ceiling & runtime enforcement
// ---------------------------------------------------------------------------

#[tokio::test]
async fn allowed_inject_ceiling_clamps_manifest_and_enforces_runtime_service_calls() {
  use cordis_package_wasm::{WasmCapabilitySet, WasmRpcService};
  use std::sync::atomic::{AtomicUsize, Ordering};

  // 1. Default deny_all() has empty allowed_inject; from_manifest & clamp_to intersect properly.
  let empty = WasmCapabilitySet::deny_all();
  assert!(empty.allowed_inject().is_empty());

  let manifest = WasmPluginManifest::new("inject-test").with_inject(["svc_ok", "svc_escalated"]);
  let from_m = WasmCapabilitySet::from_manifest(&manifest).unwrap();
  assert!(from_m.allowed_inject().contains("svc_ok"));
  assert!(from_m.allowed_inject().contains("svc_escalated"));

  let ceiling = WasmCapabilitySet::deny_all().with_allowed_inject(["svc_ok", "svc_loader_only"]);
  let clamped = from_m.clamp_to(&ceiling);
  assert_eq!(clamped.allowed_inject().len(), 1);
  assert!(clamped.allowed_inject().contains("svc_ok"));
  assert!(!clamped.allowed_inject().contains("svc_escalated"));
  assert!(!clamped.allowed_inject().contains("svc_loader_only"));

  // 2. Loader resolve_manifest_inject intersects O(1) per entry and defaults to empty.
  let empty_loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  assert!(!empty_loader.resolve_manifest_inject(&manifest).contains("svc_ok"));

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_inject(["svc_ok", "svc_loader_only"]);
  let resolved = loader.resolve_manifest_inject(&manifest);
  assert!(resolved.contains("svc_ok"));
  assert!(!resolved.contains("svc_escalated"));
  assert!(!resolved.contains("svc_loader_only"));

  // 3. Runtime enforcement: manifest-sourced plugin can call svc_ok, denied for svc_escalated.
  let ok_hits = Arc::new(AtomicUsize::new(0));
  let ok_hits_cb = Arc::clone(&ok_hits);
  let esc_hits = Arc::new(AtomicUsize::new(0));
  let esc_hits_cb = Arc::clone(&esc_hits);

  let ctx = Context::new();
  ctx
    .provide_named(
      "svc_ok",
      Arc::new(WasmRpcService::new_sync("svc_ok", move |_m, _p| {
        ok_hits_cb.fetch_add(1, Ordering::SeqCst);
        Ok(Vec::new())
      })),
    )
    .unwrap();
  ctx
    .provide_named(
      "svc_escalated",
      Arc::new(WasmRpcService::new_sync("svc_escalated", move |_m, _p| {
        esc_hits_cb.fetch_add(1, Ordering::SeqCst);
        Ok(Vec::new())
      })),
    )
    .unwrap();

  let ok_wasm = common::build_service_calling_plugin_wasm("svc_ok", "ping", None);
  let ok_comp = loader
    .into_component(
      loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: manifest.name.clone(), bytes: (ok_wasm) },
          cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest.clone()), observer: None },
    )
    .unwrap();
  let f_ok = ctx.components().use_component_with(ok_comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(f_ok.settle().await, FiberSnapshot::Active);
  assert_eq!(ok_hits.load(Ordering::SeqCst), 1);
  f_ok.dispose().await.unwrap();

  let esc_wasm = common::build_service_calling_plugin_wasm("svc_escalated", "ping", None);
  let esc_comp = loader
    .into_component(
      loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: manifest.name.clone(), bytes: (esc_wasm.clone()) },
          cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest.clone()), observer: None },
    )
    .unwrap();
  let f_esc = ctx.components().use_component_with(esc_comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert!(matches!(f_esc.settle().await, FiberSnapshot::Failed { reason } if reason.contains("capability denied")));
  assert_eq!(esc_hits.load(Ordering::SeqCst), 0);

  // 4. Loader-sourced into_component still honors explicit Inject without needing allowed_inject.
  let direct_compiled = empty_loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("direct-inject").into(), bytes: (esc_wasm) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let direct_comp =
    empty_loader.into_component(direct_compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["svc_escalated"]), ..cordis_package_wasm::ComponentOptions::default() }).unwrap();
  let f_direct = ctx.components().use_component_with(direct_comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(f_direct.settle().await, FiberSnapshot::Active);
  assert_eq!(esc_hits.load(Ordering::SeqCst), 1);
  f_direct.dispose().await.unwrap();
}

// ---------------------------------------------------------------------------
// P1-2: Strict trust name binding, custom verifier fail-closed & signer key ID,
//       outbound host scheme restriction, and symlinked .wasm.sig rejection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn strict_trust_custom_verifier_outbound_scheme_and_sig_symlink_hardening() {
  use cordis_package_wasm::OutboundHostMatcher;
  use url::Url;

  let wasm = common::build_static_plugin_wasm(b"ok", b"pong");
  let kp = MlDsa65Keypair::generate().unwrap();

  // Req 1: Strict rejects unsigned manifest that renames a signed compiled plugin.
  let strict_loader = WasmPluginLoader::with_defaults().unwrap().with_trusted_key(kp.public_key().clone());
  let env = sign_wasm_artifact(kp.secret_key(), &wasm, Some("orig-plugin".to_owned()), None).unwrap();
  let compiled = strict_loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: ("orig-plugin").into(), bytes: (wasm.clone()) },
      cordis_package_wasm::CompileOptions { envelope: Some((env).clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .unwrap();

  let renamed_manifest = WasmPluginManifest::new("renamed-plugin");
  assert!(!renamed_manifest.has_policy_overrides());
  let before = strict_loader.ledger_len();
  let err = strict_loader
    .into_component(compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(renamed_manifest.clone()), observer: None })
    .err()
    .expect("renamed unsigned manifest must be rejected under Strict");
  assert!(matches!(err, WasmHostError::UnsignedPluginRejected { ref plugin_name } if plugin_name == "renamed-plugin"), "expected UnsignedPluginRejected, got: {err:?}");
  assert_eq!(strict_loader.ledger_len(), before + 1);
  assert_eq!(strict_loader.ledger_snapshot().iter().nth(before).unwrap().kind, "wasm.rejected");

  // Same name (or empty name) without policy overrides still succeeds.
  assert!(
    strict_loader
      .into_component(compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(WasmPluginManifest::new("orig-plugin").clone()), observer: None })
      .is_ok()
  );
  assert!(
    strict_loader.into_component(compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(WasmPluginManifest::new("").clone()), observer: None }).is_ok()
  );

  // Req 2: Signed manifest with policy overrides verified via unified ML-DSA-65 envelope logs "wasm.load".
  let ml_base = WasmPluginManifest::new("orig-plugin").with_allowed_events(["evt:a"]);
  let ml_sig = sign_wasm_artifact(kp.secret_key(), &wasm, Some(ml_base.name.clone()), Some(&ml_base)).unwrap();
  let ml_signed_manifest = ml_base.with_signature(ml_sig);

  let comp = strict_loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(ml_signed_manifest), observer: None }).unwrap();
  let ctx = Context::new();
  let before = strict_loader.ledger_len();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let snapshot = strict_loader.ledger_snapshot();
  assert_eq!(snapshot.iter().nth(before).unwrap().kind, "wasm.load", "signed plugin must log wasm.load, not wasm.load.unsigned");
  fiber.dispose().await.unwrap();

  // Req 5: OutboundHostMatcher::is_allowed restricts to http/https schemes only.
  let matcher = OutboundHostMatcher::compile(["api.example.com", "*.trusted.dev"]).unwrap();
  assert!(matcher.is_allowed(&Url::parse("http://api.example.com/v1").unwrap()));
  assert!(matcher.is_allowed(&Url::parse("https://api.example.com/v1").unwrap()));
  assert!(matcher.is_allowed(&Url::parse("https://sub.trusted.dev/ok").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("ftp://api.example.com/file").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("ws://api.example.com/socket").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("wss://sub.trusted.dev/socket").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("file://api.example.com/etc/passwd").unwrap()));

  // Req 6: Symlinked .wasm.sig sidecar rejected by O_NOFOLLOW (confined and unconfined).
  #[cfg(unix)]
  {
    let dir = common::TempDir::new("sec-sig-symlink");
    let wasm_path = dir.join("plugin.wasm");
    std::fs::write(&wasm_path, &wasm).unwrap();
    let real_sig_path = dir.join("real.wasm.sig");
    let sig_env = sign_wasm_artifact(kp.secret_key(), &wasm, Some("plugin".to_owned()), None).unwrap();
    std::fs::write(&real_sig_path, encode_wasm_envelope(&sig_env).unwrap()).unwrap();
    let symlink_sig_path = cordis_package_wasm::wasm_signature_sidecar_path(&wasm_path);
    std::os::unix::fs::symlink(&real_sig_path, &symlink_sig_path).unwrap();

    let confined_loader = WasmPluginLoader::with_defaults().unwrap().with_trusted_key(kp.public_key().clone()).with_module_root(&dir);
    let err = confined_loader
      .compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)), cordis_package_wasm::CompileOptions::default())
      .await
      .map(|o| o.unwrap())
      .err()
      .expect("confined symlinked .wasm.sig must be rejected");
    assert!(matches!(err, WasmHostError::CapabilityDenied(_)), "expected CapabilityDenied for confined symlinked .wasm.sig, got: {err:?}");

    let unconfined_loader = WasmPluginLoader::with_defaults().unwrap().with_trusted_key(kp.public_key().clone());
    assert!(
      unconfined_loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).is_err(),
      "unconfined symlinked .wasm.sig must be rejected by O_NOFOLLOW"
    );
  }
}

// ---------------------------------------------------------------------------
// P1-3: Revoked ML-DSA-65 key preserved across envelope & manifest verification
// ---------------------------------------------------------------------------

#[tokio::test]
async fn revoked_ml_dsa_65_key_returns_revoked_key_error_for_envelopes_and_manifests() {
  let wasm = common::build_static_plugin_wasm(b"ok", b"pong");
  let digest = blake3_hash(&wasm);
  let kp = MlDsa65Keypair::generate().unwrap();
  let key_id = kp.public_key().key_id();

  let mut store = TrustStore::new();
  store.insert(kp.public_key().clone()).unwrap();
  store.revoke(key_id);

  // 1. Envelope verification distinguishes RevokedKey from UntrustedKey.
  let env = sign_wasm_artifact(kp.secret_key(), &wasm, Some("revoked-plugin".to_owned()), None).unwrap();
  assert!(matches!(verify_wasm_envelope_with_digest(&store, digest, &env, Some("revoked-plugin"), None), Err(WasmHostError::RevokedKey { key_id: got }) if got == key_id));

  let other_kp = MlDsa65Keypair::generate().unwrap();
  let other_env = sign_wasm_artifact(other_kp.secret_key(), &wasm, Some("other".to_owned()), None).unwrap();
  assert!(matches!(verify_wasm_envelope_with_digest(&store, digest, &other_env, Some("other"), None), Err(WasmHostError::UntrustedKey { key_id: got }) if got == other_kp.public_key().key_id()));

  // 2. Direct verify_wasm_envelope_with_digest with manifest reports revoked key.
  let base_manifest = WasmPluginManifest::new("revoked-plugin");
  let sig = sign_wasm_artifact(kp.secret_key(), &wasm, Some(base_manifest.name.clone()), Some(&base_manifest)).unwrap();
  let signed_manifest = base_manifest.with_signature(sig.clone());
  assert!(matches!(verify_wasm_envelope_with_digest(&store, digest, &sig, Some(&signed_manifest.name), Some(&signed_manifest)), Err(WasmHostError::RevokedKey { key_id: got }) if got == key_id));

  // 3. Loader preserves WasmHostError::RevokedKey on manifest compile and records wasm.rejected.
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_store(store);
  let before = loader.ledger_len();
  let err = loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: signed_manifest.name.clone(), bytes: (wasm.clone()) },
      cordis_package_wasm::CompileOptions { manifest: Some(signed_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .err()
    .expect("revoked key must be rejected");
  assert!(matches!(err, WasmHostError::RevokedKey { key_id: got } if got == key_id), "expected RevokedKey, got: {err:?}");
  assert_eq!(loader.ledger_len(), before + 1);
  assert_eq!(loader.ledger_snapshot().iter().nth(before).unwrap().kind, "wasm.rejected");
}

// ---------------------------------------------------------------------------
// P1-4: Disposal health reports Aborted while async disposal runs, Disposed after
// ---------------------------------------------------------------------------

#[tokio::test]
async fn disposal_health_reports_aborted_during_async_dispose_and_disposed_after() {
  use cordis_package_wasm::{WasmPluginHealth, WasmRpcService};

  let entered = Arc::new(tokio::sync::Notify::new());
  let entered_cb = Arc::clone(&entered);
  let release = Arc::new(tokio::sync::Notify::new());
  let release_cb = Arc::clone(&release);

  let ctx = Context::new();
  ctx
    .provide_named(
      "dispose_gate",
      Arc::new(WasmRpcService::new("dispose_gate", move |_method, _payload| {
        let entered = Arc::clone(&entered_cb);
        let release = Arc::clone(&release_cb);
        Box::pin(async move {
          entered.notify_one();
          release.notified().await;
          Ok(Vec::new())
        })
      })),
    )
    .unwrap();

  // Guest whose `dispose` export invokes `host.call("dispose_gate", "wait", [])`.
  let svc_hex = common::escape_wat_bytes(b"dispose_gate");
  let wat = format!(
    r#"(component
  (import "cordis:plugin/host@1.0.0" (instance $host
    (export "call" (func (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
  ))
  (core module $mem_mod
    (memory (export "memory") 2)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $o i32) (param $os i32) (param $a i32) (param $n i32) (result i32)
      (local $p i32) (local $m i32)
      (local.set $m (i32.sub (local.get $a) (i32.const 1)))
      (local.set $p (i32.and (i32.add (global.get $bump) (local.get $m)) (i32.xor (local.get $m) (i32.const -1))))
      (global.set $bump (i32.add (local.get $p) (local.get $n)))
      (local.get $p)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))
  (alias export $host "call" (func $host_call))
  (core func $core_host_call (canon lower (func $host_call) (memory $memory) (realloc $realloc)))
  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "host_call" (func $host_call (param i32 i32 i32 i32 i32 i32 i32)))
    (data (i32.const 64) "{svc_hex}")
    (data (i32.const 128) "wait")
    (func (export "apply") (param i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
    (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
    (func (export "dispose")
      (call $host_call (i32.const 64) (i32.const 12) (i32.const 128) (i32.const 4) (i32.const 0) (i32.const 0) (i32.const 256))
    )
  )
  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance (export "memory" (memory $memory)) (export "host_call" (func $core_host_call))))
  ))
  {lifts}
)"#,
    lifts = common::GUEST_LIFTS_AND_EXPORT_WAT,
  );
  let wasm = wat::parse_str(&wat).expect("dispose-gate plugin WAT");

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("dispose-health").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let observer = WasmPluginObserver::new();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["dispose_gate"]), manifest: None, observer: Some(observer.clone()) }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  let handle = observer.latest_handle().unwrap();
  assert_eq!(handle.health(), WasmPluginHealth::Healthy);
  assert!(handle.is_alive().await);

  let dispose_task = tokio::spawn(async move { fiber.dispose().await });
  tokio::time::timeout(std::time::Duration::from_secs(5), entered.notified()).await.expect("guest dispose must reach dispose_gate");

  // While async disposal (guest.dispose()) is actively running, health() must report Aborted, NOT Disposed.
  assert_eq!(handle.health(), WasmPluginHealth::Aborted);
  assert!(!handle.is_alive().await);

  release.notify_one();
  dispose_task.await.unwrap().unwrap();

  // Only after async cleanup completes does health() transition to Disposed.
  assert_eq!(handle.health(), WasmPluginHealth::Disposed);
  assert!(!handle.is_alive().await);
}

#[tokio::test]
async fn capability_ceiling_policy_enforces_allowlist_and_trust_gated_passthrough() {
  use cordis_package_wasm::{WasmCapabilityCeilingPolicy, WasmCapabilitySet, WasmRpcService};
  use std::sync::atomic::{AtomicUsize, Ordering};
  use url::Url;

  // 1. Default loader uses deny_all allowlist policy; merge & clamp_to_policy semantics hold.
  let default_loader = WasmPluginLoader::with_defaults().unwrap();
  assert!(!default_loader.capability_ceiling().is_trust_gated_passthrough());
  assert!(default_loader.capabilities().is_empty());

  let cap_a = WasmCapabilitySet::deny_all().with_allowed_inject(["svc_a"]).with_allowed_outbound_hosts(["api.example.com"]).unwrap();
  let cap_b = WasmCapabilitySet::deny_all().with_allowed_events(["evt:ok"]).with_allowed_outbound_hosts(["cdn.example.com"]).unwrap();
  let merged = cap_a.merge(&cap_b);
  assert!(merged.allowed_inject().contains("svc_a"));
  assert!(merged.allowed_events().contains("evt:ok"));
  assert!(merged.allowed_outbound_hosts().is_allowed(&Url::parse("https://api.example.com/v1").unwrap()));
  assert!(merged.allowed_outbound_hosts().is_allowed(&Url::parse("https://cdn.example.com/v1").unwrap()));

  let req_caps = WasmCapabilitySet::deny_all().with_allowed_inject(["svc_a", "svc_b"]).with_allowed_events(["evt:ok", "evt:denied"]);
  let allowlist_clamped = req_caps.clamp_to_policy(&WasmCapabilityCeilingPolicy::allowlist(merged.clone()), true);
  assert_eq!(allowlist_clamped.allowed_inject().len(), 1);
  assert!(allowlist_clamped.allowed_inject().contains("svc_a"));
  assert_eq!(allowlist_clamped.allowed_events().len(), 1);
  assert!(allowlist_clamped.allowed_events().contains("evt:ok"));

  let passthrough = WasmCapabilityCeilingPolicy::trust_gated_passthrough();
  assert!(passthrough.is_trust_gated_passthrough());
  let trusted_pass = req_caps.clamp_to_policy(&passthrough, true);
  assert_eq!(trusted_pass.allowed_inject().len(), 2);
  assert_eq!(trusted_pass.allowed_events().len(), 2);
  let untrusted_pass = req_caps.clamp_to_policy(&passthrough, false);
  assert!(untrusted_pass.is_empty());
  let empty_pass = WasmCapabilitySet::deny_all().clamp_to_policy(&passthrough, true);
  assert!(empty_pass.is_empty());

  // 2. Runtime setup with two RPC services.
  let hits_a = Arc::new(AtomicUsize::new(0));
  let hits_a_cb = Arc::clone(&hits_a);
  let hits_b = Arc::new(AtomicUsize::new(0));
  let hits_b_cb = Arc::clone(&hits_b);

  let ctx = Context::new();
  ctx
    .provide_named(
      "svc_a",
      Arc::new(WasmRpcService::new_sync("svc_a", move |_m, _p| {
        hits_a_cb.fetch_add(1, Ordering::SeqCst);
        Ok(Vec::new())
      })),
    )
    .unwrap();
  ctx
    .provide_named(
      "svc_b",
      Arc::new(WasmRpcService::new_sync("svc_b", move |_m, _p| {
        hits_b_cb.fetch_add(1, Ordering::SeqCst);
        Ok(Vec::new())
      })),
    )
    .unwrap();

  let wasm_call_a = common::build_service_calling_plugin_wasm("svc_a", "ping", None);
  let wasm_call_b = common::build_service_calling_plugin_wasm("svc_b", "ping", None);
  let wasm_sub_evt = common::build_event_pubsub_plugin_wasm("evt:ok", "svc_a");

  // 3. Default deny_all strips manifest capabilities even under AllowUnsigned.
  let deny_loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let req_manifest = WasmPluginManifest::new("deny-test").with_inject(["svc_a", "svc_b"]).with_allowed_events(["evt:ok"]);
  let comp = deny_loader
    .into_component(
      deny_loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: req_manifest.name.clone(), bytes: (wasm_call_a.clone()) },
          cordis_package_wasm::CompileOptions { manifest: Some(req_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(req_manifest.clone()), observer: None },
    )
    .unwrap();
  let f = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert!(matches!(f.settle().await, FiberSnapshot::Failed { reason } if reason.contains("capability denied")));
  assert_eq!(hits_a.load(Ordering::SeqCst), 0);

  // 4. Explicit allowlist via with_capabilities allows svc_a and strips svc_b.
  let allow_loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_capabilities(merged);
  let comp_a = allow_loader
    .into_component(
      allow_loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: req_manifest.name.clone(), bytes: (wasm_call_a.clone()) },
          cordis_package_wasm::CompileOptions { manifest: Some(req_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(req_manifest.clone()), observer: None },
    )
    .unwrap();
  let f_a = ctx.components().use_component_with(comp_a, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(f_a.settle().await, FiberSnapshot::Active);
  assert_eq!(hits_a.load(Ordering::SeqCst), 1);
  f_a.dispose().await.unwrap();

  let comp_b = allow_loader
    .into_component(
      allow_loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: req_manifest.name.clone(), bytes: (wasm_call_b.clone()) },
          cordis_package_wasm::CompileOptions { manifest: Some(req_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(req_manifest.clone()), observer: None },
    )
    .unwrap();
  let f_b = ctx.components().use_component_with(comp_b, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert!(matches!(f_b.settle().await, FiberSnapshot::Failed { reason } if reason.contains("capability denied")));
  assert_eq!(hits_b.load(Ordering::SeqCst), 0);

  // 5. Trust-gated passthrough: signed trusted manifest receives declared capabilities; undeclared & empty stay denied.
  let kp = MlDsa65Keypair::generate().unwrap();
  let strict_pass_loader = WasmPluginLoader::with_defaults().unwrap().with_trusted_key(kp.public_key().clone()).with_capability_ceiling(WasmCapabilityCeilingPolicy::trust_gated_passthrough());

  let base_signed = WasmPluginManifest::new("trusted-pass").with_inject(["svc_a"]).with_allowed_events(["evt:ok"]);
  let sig_a = sign_wasm_artifact(kp.secret_key(), &wasm_call_a, Some(base_signed.name.clone()), Some(&base_signed)).unwrap();
  let signed_a = base_signed.clone().with_signature(sig_a);
  let comp_pa = strict_pass_loader
    .into_component(
      strict_pass_loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: signed_a.name.clone(), bytes: wasm_call_a.clone() },
          cordis_package_wasm::CompileOptions { manifest: Some(signed_a.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(signed_a.clone()), observer: None },
    )
    .unwrap();
  let f_pa = ctx.components().use_component_with(comp_pa, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(f_pa.settle().await, FiberSnapshot::Active);
  assert_eq!(hits_a.load(Ordering::SeqCst), 2);
  f_pa.dispose().await.unwrap();

  let sig_evt = sign_wasm_artifact(kp.secret_key(), &wasm_sub_evt, Some(base_signed.name.clone()), Some(&base_signed)).unwrap();
  let signed_evt = base_signed.clone().with_signature(sig_evt);
  let comp_pevt = strict_pass_loader
    .into_component(
      strict_pass_loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: signed_evt.name.clone(), bytes: wasm_sub_evt.clone() },
          cordis_package_wasm::CompileOptions { manifest: Some(signed_evt.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(signed_evt.clone()), observer: None },
    )
    .unwrap();
  let f_pevt = ctx.components().use_component_with(comp_pevt, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(f_pevt.settle().await, FiberSnapshot::Active);
  f_pevt.dispose().await.unwrap();

  // Undeclared capability (svc_b) is still denied even for a signed trusted manifest.
  let sig_b = sign_wasm_artifact(kp.secret_key(), &wasm_call_b, Some(base_signed.name.clone()), Some(&base_signed)).unwrap();
  let signed_b = base_signed.with_signature(sig_b);
  let comp_pb = strict_pass_loader
    .into_component(
      strict_pass_loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: signed_b.name.clone(), bytes: wasm_call_b.clone() },
          cordis_package_wasm::CompileOptions { manifest: Some(signed_b.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(signed_b.clone()), observer: None },
    )
    .unwrap();
  let f_pb = ctx.components().use_component_with(comp_pb, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert!(matches!(f_pb.settle().await, FiberSnapshot::Failed { reason } if reason.contains("capability denied")));
  assert_eq!(hits_b.load(Ordering::SeqCst), 0);

  // Signed trusted manifest with empty capabilities still receives zero capabilities.
  let empty_base = WasmPluginManifest::new("trusted-empty");
  let sig_empty = sign_wasm_artifact(kp.secret_key(), &wasm_call_a, Some(empty_base.name.clone()), Some(&empty_base)).unwrap();
  let signed_empty = empty_base.with_signature(sig_empty);
  let comp_empty = strict_pass_loader
    .into_component(
      strict_pass_loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: signed_empty.name.clone(), bytes: wasm_call_a.clone() },
          cordis_package_wasm::CompileOptions { manifest: Some(signed_empty.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(signed_empty.clone()), observer: None },
    )
    .unwrap();
  let f_empty = ctx.components().use_component_with(comp_empty, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert!(matches!(f_empty.settle().await, FiberSnapshot::Failed { reason } if reason.contains("capability denied")));
  assert_eq!(hits_a.load(Ordering::SeqCst), 2);

  // 6. Unsigned manifest under AllowUnsigned + TrustGatedPassthrough does NOT pass through; no-manifest plugin gets zero capabilities.
  let mixed_loader = WasmPluginLoader::with_defaults()
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_trusted_key(kp.public_key().clone())
    .with_capability_ceiling(WasmCapabilityCeilingPolicy::trust_gated_passthrough());

  let comp_unsigned = mixed_loader
    .into_component(
      mixed_loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: req_manifest.name.clone(), bytes: (wasm_call_a.clone()) },
          cordis_package_wasm::CompileOptions { manifest: Some(req_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(req_manifest.clone()), observer: None },
    )
    .unwrap();
  let f_unsigned = ctx.components().use_component_with(comp_unsigned, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert!(matches!(f_unsigned.settle().await, FiberSnapshot::Failed { reason } if reason.contains("capability denied")));
  assert_eq!(hits_a.load(Ordering::SeqCst), 2);

  // No-manifest plugin under TrustGatedPassthrough still gets zero event capabilities.
  let no_manifest_compiled = mixed_loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("no-manifest").into(), bytes: (wasm_sub_evt) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let comp_no_manifest =
    mixed_loader.into_component(no_manifest_compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["svc_a"]), ..cordis_package_wasm::ComponentOptions::default() }).unwrap();
  let f_no_manifest = ctx.components().use_component_with(comp_no_manifest, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert!(matches!(f_no_manifest.settle().await, FiberSnapshot::Failed { reason } if reason.contains("capability denied")));

  // Fallback allowlist applies to unsigned manifests under TrustGatedPassthroughWithFallback.
  let fallback_loader = WasmPluginLoader::with_defaults()
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_capability_ceiling(WasmCapabilityCeilingPolicy::trust_gated_passthrough_with_fallback(WasmCapabilitySet::deny_all().with_allowed_inject(["svc_a"])));
  let comp_fb_a = fallback_loader
    .into_component(
      fallback_loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: req_manifest.name.clone(), bytes: (wasm_call_a) },
          cordis_package_wasm::CompileOptions { manifest: Some(req_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(req_manifest.clone()), observer: None },
    )
    .unwrap();
  let f_fb_a = ctx.components().use_component_with(comp_fb_a, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(f_fb_a.settle().await, FiberSnapshot::Active);
  assert_eq!(hits_a.load(Ordering::SeqCst), 3);
  f_fb_a.dispose().await.unwrap();

  let comp_fb_b = fallback_loader
    .into_component(
      fallback_loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: req_manifest.name.clone(), bytes: (wasm_call_b) },
          cordis_package_wasm::CompileOptions { manifest: Some(req_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(req_manifest.clone()), observer: None },
    )
    .unwrap();
  let f_fb_b = ctx.components().use_component_with(comp_fb_b, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert!(matches!(f_fb_b.settle().await, FiberSnapshot::Failed { reason } if reason.contains("capability denied")));
  assert_eq!(hits_b.load(Ordering::SeqCst), 0);
}

#[cfg(unix)]
#[test]
fn trust_store_load_from_path_rejects_symlinked_trust_dir() {
  use std::os::unix::fs::symlink;

  let base = common::TempDir::new("trust-dir-sym");
  let real_dir = base.join("real-keys");
  std::fs::create_dir_all(&real_dir).unwrap();

  let kp = MlDsa65Keypair::from_seed(&[0x44u8; ML_DSA_65_SEED_LEN]);
  let key_bytes = TrustStore::new().with_key(kp.public_key().clone()).to_postcard().unwrap();
  std::fs::write(real_dir.join("k1.trust.postcard"), &key_bytes).unwrap();

  let sym_dir = base.join("sym-keys");
  symlink(&real_dir, &sym_dir).unwrap();

  let err_direct = TrustStore::load_from_path(&sym_dir).expect_err("symlinked trust-store directory must be rejected");
  assert!(matches!(err_direct, IntegrityError::Io { .. }), "expected Io error, got: {err_direct:?}");

  let trailing_slash = std::path::PathBuf::from(format!("{}/", sym_dir.display()));
  let err_trailing = TrustStore::load_from_path(&trailing_slash).expect_err("symlinked trust-store directory with trailing slash must be rejected");
  assert!(matches!(err_trailing, IntegrityError::Io { .. }), "expected Io error, got: {err_trailing:?}");
}

fn build_oversized_return_plugin_wasm(return_err: bool, byte_len: usize) -> Vec<u8> {
  let pages = ((4096 + byte_len) / 65536) + 2;
  let tag = if return_err { 1 } else { 0 };
  let fill_byte = if return_err { b'e' } else { b'a' };
  let wat = format!(
    r#"(component
  (core module $mem_mod
    (memory (export "memory") {pages})
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $o i32) (param $os i32) (param $a i32) (param $n i32) (result i32)
      (local $p i32) (local $m i32)
      (local.set $m (i32.sub (local.get $a) (i32.const 1)))
      (local.set $p (i32.and (i32.add (global.get $bump) (local.get $m)) (i32.xor (local.get $m) (i32.const -1))))
      (global.set $bump (i32.add (local.get $p) (local.get $n)))
      (local.get $p)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))
  (core module $impl_mod
    (import "env" "memory" (memory {pages}))
    (func (export "apply") (param i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (memory.fill (i32.const 4096) (i32.const {fill_byte}) (i32.const {byte_len}))
      (i32.store (i32.const 256) (i32.const {tag}))
      (i32.store (i32.const 260) (i32.const 4096))
      (i32.store (i32.const 264) (i32.const {byte_len}))
      (i32.const 256)
    )
    (func (export "dispose"))
  )
  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance (export "memory" (memory $memory))))
  ))
  {lifts}
)"#,
    lifts = common::GUEST_LIFTS_AND_EXPORT_WAT,
  );
  wat::parse_str(&wat).expect("oversized return plugin WAT")
}

#[tokio::test]
async fn guest_error_strings_are_truncated_and_oversized_guest_returns_trap_pre_copy() {
  use cordis_package_wasm::WasmPluginObserver;

  let ctx = Context::new();
  let limits = WasmResourceLimits { max_payload_bytes: 1024, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  // 1. Guest returning a 5000-byte Err(String) is truncated to <= 4096 bytes.
  let err_wasm = build_oversized_return_plugin_wasm(true, 5000);
  let compiled_err =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("big-err").into(), bytes: (err_wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let obs_err = WasmPluginObserver::new();
  let comp_err = loader.into_component(compiled_err, cordis_package_wasm::ComponentOptions { inject: Inject::empty(), manifest: None, observer: Some(obs_err.clone()) }).unwrap();
  let fiber_err = ctx.components().use_component_with(comp_err, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_err.settle().await, FiberSnapshot::Active);

  let handle_err = obs_err.latest_handle().unwrap();
  let err = handle_err.call_service_bytes("svc", "m", &[]).await.expect_err("guest Err must fail");
  assert!(
    matches!(&err, WasmHostError::Plugin { source, .. } if matches!(source.as_ref(), WasmHostError::GuestError(s) if s.len() == 4096)),
    "expected truncated GuestError (4096 bytes), got: {err:?}"
  );
  fiber_err.dispose().await.unwrap();

  // 2. Guest attempting to return 256 KiB when max_payload_bytes is 1 KiB traps pre-copy via hostcall_fuel.
  let big_ok_wasm = build_oversized_return_plugin_wasm(false, 256 * 1024);
  let compiled_big =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("big-ok").into(), bytes: (big_ok_wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let obs_big = WasmPluginObserver::new();
  let comp_big = loader.into_component(compiled_big, cordis_package_wasm::ComponentOptions { inject: Inject::empty(), manifest: None, observer: Some(obs_big.clone()) }).unwrap();
  let fiber_big = ctx.components().use_component_with(comp_big, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_big.settle().await, FiberSnapshot::Active);

  let handle_big = obs_big.latest_handle().unwrap();
  let big_err = handle_big.call_service_bytes("svc", "m", &[]).await.expect_err("oversized guest return must be rejected");
  assert!(
    matches!(&big_err, WasmHostError::Plugin { source, .. } if matches!(source.as_ref(), WasmHostError::Wasmtime(_) | WasmHostError::PayloadTooLarge { .. })),
    "expected Wasmtime trap or PayloadTooLarge, got: {big_err:?}"
  );
  fiber_big.dispose().await.unwrap();
}

#[test]
fn outbound_host_matcher_clamp_and_merge_are_exact_and_commutative() {
  use cordis_package_wasm::{OutboundHostMatcher, WasmCapabilitySet};
  use url::Url;

  let probe_urls: Vec<Url> = [
    "http://api.example.com/", "https://api.example.com/", "https://api.example.com:8443/", "http://api.example.com:443/", "https://sub.example.com/", "https://deep.sub.example.com/",
    "https://deep.sub.example.com:8443/", "http://deep.sub.example.com:443/", "https://example.com/", "https://denied.example.com/", "https://extra.trusted.org/", "http://extra.trusted.org/",
    "https://other.net/",
  ]
  .into_iter()
  .map(|u| Url::parse(u).unwrap())
  .collect();

  let assert_same_set = |a: &OutboundHostMatcher, b: &OutboundHostMatcher, label: &str| {
    for u in &probe_urls {
      assert_eq!(a.is_allowed(u), b.is_allowed(u), "{label}: mismatch for {u}");
    }
  };

  // 1. unclamped.merge(clamped) == clamped.merge(unclamped) and never re-enables denied hosts or over-restricts allowed hosts.
  let wide = WasmCapabilitySet::deny_all().with_allowed_outbound_hosts(["api.example.com", "denied.example.com"]).unwrap();
  let ceiling = WasmCapabilitySet::deny_all().with_allowed_outbound_hosts(["api.example.com"]).unwrap();
  let clamped = wide.clamp_to(&ceiling);
  let unclamped = WasmCapabilitySet::deny_all().with_allowed_outbound_hosts(["extra.trusted.org"]).unwrap();

  let m_uc = unclamped.merge(&clamped);
  let m_cu = clamped.merge(&unclamped);
  assert_same_set(m_uc.allowed_outbound_hosts(), m_cu.allowed_outbound_hosts(), "unclamped vs clamped merge");
  assert!(m_uc.allowed_outbound_hosts().is_allowed(&Url::parse("https://api.example.com/").unwrap()));
  assert!(m_uc.allowed_outbound_hosts().is_allowed(&Url::parse("https://extra.trusted.org/").unwrap()));
  assert!(!m_uc.allowed_outbound_hosts().is_allowed(&Url::parse("https://denied.example.com/").unwrap()));

  // 2. clamped_a.merge(clamped_b) == clamped_b.merge(clamped_a).
  let clamped_b = WasmCapabilitySet::deny_all()
    .with_allowed_outbound_hosts(["*.sub.example.com", "denied.example.com"])
    .unwrap()
    .clamp_to(&WasmCapabilitySet::deny_all().with_allowed_outbound_hosts(["https://*.sub.example.com"]).unwrap());
  let m_ab = clamped.merge(&clamped_b);
  let m_ba = clamped_b.merge(&clamped);
  assert_same_set(m_ab.allowed_outbound_hosts(), m_ba.allowed_outbound_hosts(), "clamped_a vs clamped_b merge");
  assert!(m_ab.allowed_outbound_hosts().is_allowed(&Url::parse("https://api.example.com/").unwrap()));
  assert!(m_ab.allowed_outbound_hosts().is_allowed(&Url::parse("https://deep.sub.example.com/").unwrap()));
  assert!(!m_ab.allowed_outbound_hosts().is_allowed(&Url::parse("http://deep.sub.example.com:443/").unwrap()));
  assert!(!m_ab.allowed_outbound_hosts().is_allowed(&Url::parse("https://denied.example.com/").unwrap()));

  // 3. Asymmetric wildcard-vs-exact clamping in both directions.
  let wild = OutboundHostMatcher::compile(["*.example.com"]).unwrap();
  let exact = OutboundHostMatcher::compile(["api.example.com"]).unwrap();
  let w_clamped_e = wild.clamp_to(&exact);
  let e_clamped_w = exact.clamp_to(&wild);
  assert_same_set(&w_clamped_e, &e_clamped_w, "wildcard vs exact clamp");
  assert!(w_clamped_e.is_allowed(&Url::parse("https://api.example.com/").unwrap()));
  assert!(!w_clamped_e.is_allowed(&Url::parse("https://sub.example.com/").unwrap()));
  assert!(!w_clamped_e.is_allowed(&Url::parse("https://example.com/").unwrap()));

  // Apex exact host does not match leading wildcard -> empty intersection immediately.
  let apex = OutboundHostMatcher::compile(["example.com"]).unwrap();
  assert!(wild.clamp_to(&apex).is_empty());
  assert!(apex.clamp_to(&wild).is_empty());

  // 4. Wildcard-vs-wildcard clamping in both directions.
  let sub_wild = OutboundHostMatcher::compile(["*.sub.example.com"]).unwrap();
  let w_sub = wild.clamp_to(&sub_wild);
  let sub_w = sub_wild.clamp_to(&wild);
  assert_same_set(&w_sub, &sub_w, "wildcard vs wildcard clamp");
  assert!(w_sub.is_allowed(&Url::parse("https://deep.sub.example.com/").unwrap()));
  assert!(!w_sub.is_allowed(&Url::parse("https://sub.example.com/").unwrap()));
  assert!(!w_sub.is_allowed(&Url::parse("https://api.example.com/").unwrap()));

  // 5. Scheme/port narrowing in both directions.
  let https_wild = OutboundHostMatcher::compile(["https://*.example.com"]).unwrap();
  let port443_wild = OutboundHostMatcher::compile(["*.example.com:443"]).unwrap();
  let narrowed_a = https_wild.clamp_to(&port443_wild);
  let narrowed_b = port443_wild.clamp_to(&https_wild);
  assert_same_set(&narrowed_a, &narrowed_b, "scheme/port narrowing");
  assert!(narrowed_a.is_allowed(&Url::parse("https://api.example.com/").unwrap()));
  assert!(!narrowed_a.is_allowed(&Url::parse("http://api.example.com:443/").unwrap()));
  assert!(!narrowed_a.is_allowed(&Url::parse("https://api.example.com:8443/").unwrap()));

  // 6. Empty intersections report is_empty() == true immediately.
  let http_api = OutboundHostMatcher::compile(["http://api.example.com"]).unwrap();
  let https_api = OutboundHostMatcher::compile(["https://api.example.com"]).unwrap();
  assert!(http_api.clamp_to(&https_api).is_empty());
  let port8443_wild = OutboundHostMatcher::compile(["*.example.com:8443"]).unwrap();
  assert!(https_wild.clamp_to(&port8443_wild).is_empty());
  let other = OutboundHostMatcher::compile(["other.net"]).unwrap();
  assert!(wild.clamp_to(&other).is_empty());

  // 7. with_allowed_outbound_hosts after clamp_to adds new hosts cleanly without applying prior ceiling.
  let extended = clamped.with_allowed_outbound_hosts(["extra.trusted.org"]).unwrap();
  assert!(extended.allowed_outbound_hosts().is_allowed(&Url::parse("https://api.example.com/").unwrap()));
  assert!(extended.allowed_outbound_hosts().is_allowed(&Url::parse("https://extra.trusted.org/").unwrap()));
  assert!(!extended.allowed_outbound_hosts().is_allowed(&Url::parse("https://denied.example.com/").unwrap()));
}

#[test]
fn wire_template_value_json_alloc_weight_and_bounded_abi_codec() {
  use cordis_package_sdk::services::ssr::{DEFAULT_MAX_JSON_DEPTH, TemplateValue};
  use cordis_package_wasm::abi::{decode_postcard, encode_postcard};
  use std::collections::BTreeMap;

  assert_eq!(TemplateValue::Null.to_json_string(), "null");
  assert_eq!(TemplateValue::Bool(true).to_json_string(), "true");
  assert_eq!(TemplateValue::Int(-42).to_json_string(), "-42");
  assert_eq!(TemplateValue::Float(f64::NAN).to_json_string(), "null");
  assert_eq!(TemplateValue::Float(f64::INFINITY).to_json_string(), "null");
  assert_eq!(TemplateValue::Float(f64::NEG_INFINITY).to_json_string(), "null");
  assert_eq!(TemplateValue::String("a\"b\\c\n\x00".into()).to_json_string(), r#""a\"b\\c\n\u0000""#);

  let mut deep = TemplateValue::Int(7);
  for _ in 0..=DEFAULT_MAX_JSON_DEPTH {
    deep = TemplateValue::List(vec![deep]);
  }
  assert_eq!(deep.to_json_string(), format!("{}null{}", "[".repeat(DEFAULT_MAX_JSON_DEPTH), "]".repeat(DEFAULT_MAX_JSON_DEPTH)));

  // O(1) early exit on huge containers when cap is small.
  let huge_list = TemplateValue::List(vec![TemplateValue::Int(1); 100_000]);
  assert!(huge_list.alloc_weight_capped(10) > 10);
  assert_eq!(huge_list.alloc_weight_capped(100_001), 100_001);

  let mut huge_map = BTreeMap::new();
  for i in 0..10_000usize {
    huge_map.insert(format!("k{i:05}"), TemplateValue::Int(i as i64));
  }
  let huge_map_val = TemplateValue::Map(huge_map);
  assert!(huge_map_val.alloc_weight_capped(10) > 10);
  assert_eq!(huge_map_val.alloc_weight_capped(usize::MAX), 1 + 10_000 * (6 + 1));

  // Unified bounded abi postcard encode/decode enforces 1 MiB limit and rejects trailing bytes.
  let oversized = vec![0xABu8; 1024 * 1024 + 64];
  assert!(matches!(encode_postcard(&oversized), Err(WasmHostError::PayloadTooLarge { .. })));
  let ok = encode_postcard(&123u32).unwrap();
  assert_eq!(decode_postcard::<u32>(&ok).unwrap(), 123);
  let mut trailing = ok;
  trailing.push(0xFF);
  assert!(matches!(decode_postcard::<u32>(&trailing), Err(WasmHostError::Postcard(postcard::Error::DeserializeBadEncoding))));
}

#[tokio::test]
async fn capability_ceiling_covers_all_seven_dimensions_resolve_inject_and_forged_signatures() {
  use cordis_package_wasm::{WasmCapabilityCeilingPolicy, WasmCapabilitySet};
  use url::Url;

  let wasm = common::build_static_plugin_wasm(b"ok", b"pong");
  let trusted_kp = MlDsa65Keypair::generate().unwrap();
  let untrusted_kp = MlDsa65Keypair::generate().unwrap();
  let revoked_kp = MlDsa65Keypair::generate().unwrap();

  let full_manifest = WasmPluginManifest::new("all-seven")
    .with_inject(["svc_ok", "svc_denied"])
    .with_allowed_events(["evt:ok", "evt:denied"])
    .with_allowed_outbound_hosts(["https://ok.example.com", "https://denied.example.com"])
    .with_allowed_env(["ENV_OK", "ENV_DENIED"])
    .with_allowed_kv_stores(["kv_ok", "kv_denied"])
    .with_allowed_variables(["VAR_OK", "VAR_DENIED"])
    .with_allowed_provides(["prov_ok", "prov_denied"]);

  let ceiling = WasmCapabilitySet::deny_all()
    .with_allowed_inject(["svc_ok"])
    .with_allowed_events(["evt:ok"])
    .with_allowed_outbound_hosts(["https://ok.example.com"])
    .unwrap()
    .with_allowed_env(["ENV_OK"])
    .with_allowed_kv_stores(["kv_ok"])
    .with_allowed_variables(["VAR_OK"])
    .with_allowed_provides(["prov_ok"]);

  // 1. All 7 dimensions clamped under Allowlist and untrusted TrustGatedPassthrough; passed through when trust_verified == true.
  let from_m = WasmCapabilitySet::from_manifest(&full_manifest).unwrap();
  let allow_clamped = from_m.clamp_to_policy(&WasmCapabilityCeilingPolicy::allowlist(ceiling.clone()), true);
  let fallback_clamped = from_m.clamp_to_policy(&WasmCapabilityCeilingPolicy::trust_gated_passthrough_with_fallback(ceiling.clone()), false);
  for clamped in [&allow_clamped, &fallback_clamped] {
    assert_eq!(clamped.allowed_inject().len(), 1);
    assert!(clamped.allowed_inject().contains("svc_ok"));
    assert_eq!(clamped.allowed_events().len(), 1);
    assert!(clamped.allowed_events().contains("evt:ok"));
    assert!(clamped.allowed_outbound_hosts().is_allowed(&Url::parse("https://ok.example.com/").unwrap()));
    assert!(!clamped.allowed_outbound_hosts().is_allowed(&Url::parse("https://denied.example.com/").unwrap()));
    assert_eq!(clamped.allowed_env().len(), 1);
    assert!(clamped.allowed_env().contains("ENV_OK"));
    assert_eq!(clamped.allowed_kv_stores().len(), 1);
    assert!(clamped.allowed_kv_stores().contains("kv_ok"));
    assert_eq!(clamped.allowed_variables().len(), 1);
    assert!(clamped.allowed_variables().contains("VAR_OK"));
    assert_eq!(clamped.allowed_provides().len(), 1);
    assert!(clamped.allowed_provides().contains("prov_ok"));
  }
  let trusted_passed = from_m.clamp_to_policy(&WasmCapabilityCeilingPolicy::trust_gated_passthrough(), true);
  assert!(trusted_passed.allowed_inject().contains("svc_denied"));
  assert!(trusted_passed.allowed_events().contains("evt:denied"));
  assert!(trusted_passed.allowed_outbound_hosts().is_allowed(&Url::parse("https://denied.example.com/").unwrap()));
  assert!(trusted_passed.allowed_env().contains("ENV_DENIED"));
  assert!(trusted_passed.allowed_kv_stores().contains("kv_denied"));
  assert!(trusted_passed.allowed_variables().contains("VAR_DENIED"));
  assert!(trusted_passed.allowed_provides().contains("prov_denied"));

  // 2. resolve_manifest_inject evaluates TrustGatedPassthrough consistently with into_component_with_manifest.
  let mut trust_store = TrustStore::new().with_key(trusted_kp.public_key().clone()).with_key(revoked_kp.public_key().clone());
  trust_store.revoke(revoked_kp.public_key().key_id());

  let pass_loader = WasmPluginLoader::with_defaults()
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_trust_store(trust_store)
    .with_capability_ceiling(WasmCapabilityCeilingPolicy::trust_gated_passthrough_with_fallback(WasmCapabilitySet::deny_all().with_allowed_inject(["svc_ok"])));

  // Unsigned manifest -> clamped to fallback (svc_ok only).
  let resolved_unsigned = pass_loader.resolve_manifest_inject(&full_manifest);
  assert!(resolved_unsigned.contains("svc_ok"));
  assert!(!resolved_unsigned.contains("svc_denied"));

  // Trusted signed manifest -> passes through all manifest inject entries (svc_ok + svc_denied).
  let trusted_sig = sign_wasm_artifact(trusted_kp.secret_key(), &wasm, Some(full_manifest.name.clone()), Some(&full_manifest)).unwrap();
  let trusted_manifest = full_manifest.clone().with_signature(trusted_sig);
  let resolved_trusted = pass_loader.resolve_manifest_inject(&trusted_manifest);
  assert!(resolved_trusted.contains("svc_ok"));
  assert!(resolved_trusted.contains("svc_denied"));

  // Trusted signed manifest with expected_blake3 -> verified and passes through; forged signature -> clamped to fallback.
  let digest_hex = blake3_hash(&wasm).to_hex();
  let pinned_base = full_manifest.clone().with_expected_blake3(digest_hex);
  let pinned_sig = sign_wasm_artifact(trusted_kp.secret_key(), &wasm, Some(pinned_base.name.clone()), Some(&pinned_base)).unwrap();
  let pinned_valid = pinned_base.clone().with_signature(pinned_sig.clone());
  assert!(pass_loader.resolve_manifest_inject(&pinned_valid).contains("svc_denied"));

  let mut forged_sig = pinned_sig;
  let mut forged_bytes = *forged_sig.signature.as_bytes();
  forged_bytes[0] ^= 0xFF;
  forged_sig.signature = MlDsa65Signature::from_bytes(forged_bytes);
  let pinned_forged = pinned_base.with_signature(forged_sig.clone());
  let resolved_forged = pass_loader.resolve_manifest_inject(&pinned_forged);
  assert!(resolved_forged.contains("svc_ok"));
  assert!(!resolved_forged.contains("svc_denied"));

  // Untrusted key and revoked key -> clamped to fallback in resolve_manifest_inject.
  let untrusted_sig = sign_wasm_artifact(untrusted_kp.secret_key(), &wasm, Some(full_manifest.name.clone()), Some(&full_manifest)).unwrap();
  let untrusted_manifest = full_manifest.clone().with_signature(untrusted_sig);
  assert!(!pass_loader.resolve_manifest_inject(&untrusted_manifest).contains("svc_denied"));

  let revoked_sig = sign_wasm_artifact(revoked_kp.secret_key(), &wasm, Some(full_manifest.name.clone()), Some(&full_manifest)).unwrap();
  let revoked_manifest = full_manifest.clone().with_signature(revoked_sig);
  assert!(!pass_loader.resolve_manifest_inject(&revoked_manifest).contains("svc_denied"));

  // 3. Under AllowUnsigned + TrustGatedPassthrough, forged/untrusted/revoked manifest signatures are strictly rejected.
  let compiled_unsigned = pass_loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("all-seven").into(), bytes: (wasm.clone()) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();
  assert!(
    matches!(
      pass_loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: untrusted_manifest.name.clone(), bytes: (wasm.clone()) },
          cordis_package_wasm::CompileOptions { manifest: Some(untrusted_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() }
        )
        .await
        .map(|o| o.unwrap()),
      Err(WasmHostError::UntrustedKey { .. } | WasmHostError::IntegrityMismatch { .. })
    ),
    "untrusted key signature must be rejected even under AllowUnsigned + TrustGatedPassthrough"
  );
  assert!(
    matches!(
      pass_loader.into_component(compiled_unsigned.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(untrusted_manifest.clone()), observer: None }),
      Err(WasmHostError::UntrustedKey { .. } | WasmHostError::IntegrityMismatch { .. })
    ),
    "untrusted key signature must be rejected in into_component_with_manifest"
  );
  assert!(
    matches!(
      pass_loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: pinned_forged.name.clone(), bytes: wasm.clone() },
          cordis_package_wasm::CompileOptions { manifest: Some(pinned_forged.clone()), ..cordis_package_wasm::CompileOptions::default() }
        )
        .await
        .map(|o| o.unwrap()),
      Err(WasmHostError::InvalidSignature { .. } | WasmHostError::IntegrityMismatch { .. })
    ),
    "forged signature must be rejected even under AllowUnsigned + TrustGatedPassthrough"
  );
  assert!(
    matches!(
      pass_loader.into_component(compiled_unsigned.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(pinned_forged.clone()), observer: None }),
      Err(WasmHostError::InvalidSignature { .. } | WasmHostError::IntegrityMismatch { .. })
    ),
    "forged signature must be rejected in into_component_with_manifest"
  );
  assert!(
    matches!(
      pass_loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: revoked_manifest.name.clone(), bytes: (wasm.clone()) },
          cordis_package_wasm::CompileOptions { manifest: Some(revoked_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() }
        )
        .await
        .map(|o| o.unwrap()),
      Err(WasmHostError::RevokedKey { .. })
    ),
    "revoked key signature must be rejected even under AllowUnsigned + TrustGatedPassthrough"
  );
  assert!(
    matches!(
      pass_loader.into_component(compiled_unsigned, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(revoked_manifest.clone()), observer: None }),
      Err(WasmHostError::RevokedKey { .. })
    ),
    "revoked key signature must be rejected in into_component_with_manifest"
  );

  // Valid trusted signed manifest succeeds under AllowUnsigned + TrustGatedPassthrough.
  let compiled_trusted = pass_loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: trusted_manifest.name.clone(), bytes: (wasm) },
      cordis_package_wasm::CompileOptions { manifest: Some(trusted_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .unwrap();
  assert!(pass_loader.into_component(compiled_trusted, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(trusted_manifest.clone()), observer: None }).is_ok());
}

#[tokio::test]
async fn per_plugin_capability_ceiling_clamps_independently_by_name_and_id() {
  use cordis_package_wasm::{WasmCapabilityCeilingPolicy, WasmCapabilitySet, WasmRpcService};
  use std::collections::HashMap;
  use std::sync::atomic::{AtomicUsize, Ordering};

  let mut ceilings = HashMap::new();
  ceilings.insert("plugin-a".to_owned(), WasmCapabilitySet::deny_all().with_allowed_inject(["svc_a"]).with_allowed_events(["evt:a"]));
  ceilings.insert("plugin-b".to_owned(), WasmCapabilitySet::deny_all().with_allowed_inject(["svc_b"]).with_allowed_events(["evt:b"]));

  let policy = WasmCapabilityCeilingPolicy::per_plugin(ceilings.clone());
  assert!(policy.is_per_plugin());
  assert!(!policy.is_trust_gated_passthrough());
  assert_eq!(policy.per_plugin_ceilings().map(HashMap::len), Some(2));
  assert!(policy.as_allowlist().is_empty());

  // Unit clamping semantics: clamp_to_policy fails closed to default; clamp_to_policy_for_plugin uses plugin entry.
  let req_both = WasmCapabilitySet::deny_all().with_allowed_inject(["svc_a", "svc_b"]).with_allowed_events(["evt:a", "evt:b"]);
  assert!(req_both.clamp_to_policy(&policy, true).is_empty());

  let clamped_a = req_both.clamp_to_policy_for_plugin(&policy, "plugin-a", true);
  assert!(clamped_a.allowed_inject().contains("svc_a"));
  assert!(!clamped_a.allowed_inject().contains("svc_b"));
  assert!(clamped_a.allowed_events().contains("evt:a"));
  assert!(!clamped_a.allowed_events().contains("evt:b"));

  let clamped_unknown = req_both.clamp_to_policy_for_plugin(&policy, "plugin-unknown", true);
  assert!(clamped_unknown.is_empty());

  // Custom default fallback applies only to unlisted plugins.
  let policy_with_default = WasmCapabilityCeilingPolicy::per_plugin_with_default(ceilings.clone(), WasmCapabilitySet::deny_all().with_allowed_inject(["svc_default"]));
  let req_default = WasmCapabilitySet::deny_all().with_allowed_inject(["svc_a", "svc_default"]);
  assert!(req_default.clamp_to_policy_for_plugin(&policy_with_default, "plugin-unknown", false).allowed_inject().contains("svc_default"));
  assert!(!req_default.clamp_to_policy_for_plugin(&policy_with_default, "plugin-a", false).allowed_inject().contains("svc_default"));

  // Real Wasmtime execution with per-plugin ceilings.
  let hits_a = Arc::new(AtomicUsize::new(0));
  let hits_a_cb = Arc::clone(&hits_a);
  let hits_b = Arc::new(AtomicUsize::new(0));
  let hits_b_cb = Arc::clone(&hits_b);

  let ctx = Context::new();
  ctx
    .provide_named(
      "svc_a",
      Arc::new(WasmRpcService::new_sync("svc_a", move |_m, _p| {
        hits_a_cb.fetch_add(1, Ordering::SeqCst);
        Ok(Vec::new())
      })),
    )
    .unwrap();
  ctx
    .provide_named(
      "svc_b",
      Arc::new(WasmRpcService::new_sync("svc_b", move |_m, _p| {
        hits_b_cb.fetch_add(1, Ordering::SeqCst);
        Ok(Vec::new())
      })),
    )
    .unwrap();

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_per_plugin_capabilities(ceilings);

  let man_a = WasmPluginManifest::new("plugin-a").with_inject(["svc_a", "svc_b"]);
  let man_b = WasmPluginManifest::new("plugin-b").with_inject(["svc_a", "svc_b"]);
  let man_c = WasmPluginManifest::new("plugin-c").with_inject(["svc_a", "svc_b"]);

  // resolve_manifest_inject clamps each plugin against its own entry (and denies unlisted plugins).
  let inj_a = loader.resolve_manifest_inject(&man_a);
  assert!(inj_a.contains("svc_a") && !inj_a.contains("svc_b"));
  let inj_b = loader.resolve_manifest_inject(&man_b);
  assert!(inj_b.contains("svc_b") && !inj_b.contains("svc_a"));
  let inj_c = loader.resolve_manifest_inject(&man_c);
  assert!(!inj_c.contains("svc_a") && !inj_c.contains("svc_b"));

  let wasm_call_a = common::build_service_calling_plugin_wasm("svc_a", "ping", None);
  let wasm_call_b = common::build_service_calling_plugin_wasm("svc_b", "ping", None);

  // plugin-a succeeds on svc_a and is denied on svc_b.
  let comp_a_ok = loader
    .into_component(
      loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: man_a.name.clone(), bytes: (wasm_call_a.clone()) },
          cordis_package_wasm::CompileOptions { manifest: Some(man_a.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(man_a.clone()), observer: None },
    )
    .unwrap();
  let f_a_ok = ctx.components().use_component_with(comp_a_ok, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(f_a_ok.settle().await, FiberSnapshot::Active);
  assert_eq!(hits_a.load(Ordering::SeqCst), 1);
  f_a_ok.dispose().await.unwrap();

  let comp_a_bad = loader
    .into_component(
      loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: man_a.name.clone(), bytes: (wasm_call_b.clone()) },
          cordis_package_wasm::CompileOptions { manifest: Some(man_a.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(man_a.clone()), observer: None },
    )
    .unwrap();
  let f_a_bad = ctx.components().use_component_with(comp_a_bad, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert!(matches!(f_a_bad.settle().await, FiberSnapshot::Failed { reason } if reason.contains("capability denied")));
  assert_eq!(hits_b.load(Ordering::SeqCst), 0);

  // plugin-b succeeds on svc_b and is denied on svc_a.
  let comp_b_ok = loader
    .into_component(
      loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: man_b.name.clone(), bytes: (wasm_call_b.clone()) },
          cordis_package_wasm::CompileOptions { manifest: Some(man_b.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(man_b.clone()), observer: None },
    )
    .unwrap();
  let f_b_ok = ctx.components().use_component_with(comp_b_ok, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(f_b_ok.settle().await, FiberSnapshot::Active);
  assert_eq!(hits_b.load(Ordering::SeqCst), 1);
  f_b_ok.dispose().await.unwrap();

  let comp_b_bad = loader
    .into_component(
      loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: man_b.name.clone(), bytes: (wasm_call_a.clone()) },
          cordis_package_wasm::CompileOptions { manifest: Some(man_b.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(man_b.clone()), observer: None },
    )
    .unwrap();
  let f_b_bad = ctx.components().use_component_with(comp_b_bad, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert!(matches!(f_b_bad.settle().await, FiberSnapshot::Failed { reason } if reason.contains("capability denied")));
  assert_eq!(hits_a.load(Ordering::SeqCst), 1);

  // Unlisted plugin-c falls back to deny_all() and is denied on svc_a.
  let comp_c_bad = loader
    .into_component(
      loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: man_c.name.clone(), bytes: (wasm_call_a.clone()) },
          cordis_package_wasm::CompileOptions { manifest: Some(man_c.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(man_c.clone()), observer: None },
    )
    .unwrap();
  let f_c_bad = ctx.components().use_component_with(comp_c_bad, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert!(matches!(f_c_bad.settle().await, FiberSnapshot::Failed { reason } if reason.contains("capability denied")));
  assert_eq!(hits_a.load(Ordering::SeqCst), 1);

  // Manifest with empty name resolves ceiling via compiled plugin ID ("plugin-a").
  let compiled_by_id =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("plugin-a").into(), bytes: (wasm_call_a) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let empty_name_manifest = WasmPluginManifest::new("").with_inject(["svc_a", "svc_b"]);
  let comp_by_id = loader.into_component(compiled_by_id, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(empty_name_manifest.clone()), observer: None }).unwrap();
  let f_by_id = ctx.components().use_component_with(comp_by_id, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(f_by_id.settle().await, FiberSnapshot::Active);
  assert_eq!(hits_a.load(Ordering::SeqCst), 2);
  f_by_id.dispose().await.unwrap();
}

#[tokio::test]
async fn per_plugin_ceiling_rejects_sidecar_name_spoofing() {
  use cordis_package_wasm::{WasmCapabilitySet, WasmRpcService};
  use std::collections::HashMap;
  use std::sync::atomic::{AtomicUsize, Ordering};

  let ctx = Context::new();
  let hits_victim = Arc::new(AtomicUsize::new(0));
  let hits_victim_cb = Arc::clone(&hits_victim);
  ctx
    .provide_named(
      "svc_secret",
      Arc::new(WasmRpcService::new_sync("svc_secret", move |_m, _p| {
        hits_victim_cb.fetch_add(1, Ordering::SeqCst);
        Ok(Vec::new())
      })),
    )
    .unwrap();

  let mut ceilings = HashMap::new();
  ceilings.insert("victim-plugin".to_owned(), WasmCapabilitySet::deny_all().with_allowed_inject(["svc_secret"]));
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_per_plugin_capabilities(ceilings);

  let wasm_call_secret = common::build_service_calling_plugin_wasm("svc_secret", "ping", None);
  let compiled_attacker =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: "attacker-plugin".into(), bytes: wasm_call_secret }, cordis_package_wasm::CompileOptions::default()).await.unwrap().unwrap();
  // Untrusted manifest spoofs victim-plugin's name: must NOT inherit victim-plugin's ceiling.
  let spoofed_manifest = WasmPluginManifest::new("victim-plugin").with_inject(["svc_secret"]);
  let comp = loader.into_component(compiled_attacker, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(spoofed_manifest), observer: None }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert!(matches!(fiber.settle().await, FiberSnapshot::Failed { reason } if reason.contains("capability denied")));
  assert_eq!(hits_victim.load(Ordering::SeqCst), 0);
}

#[test]
fn host_config_validation_rejects_diamond_dag_in_linear_time() {
  use cordis_package_wasm::abi::{WasmConfigEntry, WasmConfigValue};

  let levels = 32usize;
  let mut nodes = Vec::with_capacity(levels);
  for i in 0..levels - 1 {
    let next = (i + 1) as u32;
    nodes.push(WasmConfigValue::Array(vec![next, next]));
  }
  nodes.push(WasmConfigValue::Int(1));
  let entry = WasmConfigEntry { key: "bomb".to_owned(), value: WasmConfigValue::Array(vec![0, 0]), nodes };
  let encoded = cordis_package_wasm::encode_postcard(&vec![entry.clone()]).unwrap();
  assert!(encoded.len() < 512, "diamond DAG payload should be compact, got {} bytes", encoded.len());

  let schema = WasmConfigSchema::new().with_field("bomb", WasmConfigFieldType::Array, true);
  let started = std::time::Instant::now();
  let err = schema.validate_config_entries("dag-plugin", &[entry]).expect_err("diamond DAG must be rejected");
  assert!(started.elapsed() < std::time::Duration::from_secs(1), "DAG rejection must complete in O(N) time");
  assert!(err.to_string().contains("already visited"), "unexpected error: {err}");
}

#[tokio::test]
async fn outbound_host_matcher_whatwg_normalization_and_wasi_validation() {
  let matcher = cordis_package_wasm::OutboundHostMatcher::compile(["[0:0::1]", "[::1]:80", "example.com:80", "api.example.com:443", "bücher.example", "0x7f.0.0.1", "UPPER.EXAMPLE."]).unwrap();
  assert!(matcher.is_allowed(&url::Url::parse("http://[::1]/").unwrap()));
  assert!(matcher.is_allowed(&url::Url::parse("https://[::1]/").unwrap()));
  assert!(matcher.is_allowed(&url::Url::parse("http://example.com/").unwrap()));
  assert!(matcher.is_allowed(&url::Url::parse("http://example.com:80/").unwrap()));
  assert!(!matcher.is_allowed(&url::Url::parse("https://example.com/").unwrap()));
  assert!(!matcher.is_allowed(&url::Url::parse("http://example.com:8080/").unwrap()));
  assert!(matcher.is_allowed(&url::Url::parse("https://api.example.com/").unwrap()));
  assert!(matcher.is_allowed(&url::Url::parse("https://api.example.com:443/").unwrap()));
  assert!(!matcher.is_allowed(&url::Url::parse("http://api.example.com/").unwrap()));
  assert!(matcher.is_allowed(&url::Url::parse("https://xn--bcher-kva.example/path").unwrap()));
  assert!(matcher.is_allowed(&url::Url::parse("http://127.0.0.1/").unwrap()));
  assert!(matcher.is_allowed(&url::Url::parse("https://upper.example/").unwrap()));

  // Invalid loader WASI policy must be rejected by into_component (manifest and manifest-less).
  let bad_wasi = WasmWasiPolicy::default().with_env("", "bad");
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_wasi_policy(bad_wasi);
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: "wasi-bad".into(), bytes: common::build_plugin(1) }, cordis_package_wasm::CompileOptions::default()).await.unwrap().unwrap();
  assert!(loader.into_component(compiled.clone(), cordis_package_wasm::ComponentOptions::default()).is_err(), "manifest-less into_component must validate loader wasi_policy");
  assert!(
    loader.into_component(compiled, cordis_package_wasm::ComponentOptions { manifest: Some(WasmPluginManifest::new("wasi-bad")), ..Default::default() }).is_err(),
    "manifest into_component must validate loader wasi_policy"
  );
}

#[test]
fn validate_fs_root_negative_cases() {
  // 1. Empty / whitespace-only
  for empty in ["", "   ", "\t\n"] {
    assert!(matches!(cordis_package_wasm::validate_fs_root(empty), Err(WasmHostError::InvalidManifest(_))), "validate_fs_root must reject empty root {empty:?} as InvalidManifest");
  }
  // 2. URL schemes
  for url_root in ["file:///etc", "https://example.com/sub", "mem://bucket", "a://b"] {
    assert!(matches!(cordis_package_wasm::validate_fs_root(url_root), Err(WasmHostError::CapabilityDenied(_))), "validate_fs_root must reject URL scheme {url_root:?} as CapabilityDenied");
  }
  // 3. Absolute paths (POSIX / UNC / backslash-rooted)
  for abs in ["/etc", "/tmp/sub", "\\windows\\system32", "\\\\server\\share"] {
    assert!(matches!(cordis_package_wasm::validate_fs_root(abs), Err(WasmHostError::CapabilityDenied(_))), "validate_fs_root must reject absolute path {abs:?} as CapabilityDenied");
  }
  // 4. Path traversal (`..`)
  for trav in ["..", "a/../b", "../escape", "sub\\..\\escape"] {
    assert!(matches!(cordis_package_wasm::validate_fs_root(trav), Err(WasmHostError::CapabilityDenied(_))), "validate_fs_root must reject traversal {trav:?} as CapabilityDenied");
  }
  // 5. Windows drive prefixes
  for drive in ["C:foo", "C:\\foo", "d:/bar"] {
    assert!(matches!(cordis_package_wasm::validate_fs_root(drive), Err(WasmHostError::CapabilityDenied(_))), "validate_fs_root must reject drive prefix {drive:?} as CapabilityDenied");
  }
  // 6. Embedded NUL byte
  assert!(matches!(cordis_package_wasm::validate_fs_root("good\0bad"), Err(WasmHostError::CapabilityDenied(_))), "validate_fs_root must reject NUL byte as CapabilityDenied");
  // 7. Unconfined workspace root (`.`, `./`, `./.`)
  for dot in [".", "./", "./.", ".//."] {
    assert!(matches!(cordis_package_wasm::validate_fs_root(dot), Err(WasmHostError::CapabilityDenied(_))), "validate_fs_root must reject unconfined dot root {dot:?} as CapabilityDenied");
  }

  // Valid relative paths (including surrounding whitespace trimming)
  assert_eq!(cordis_package_wasm::validate_fs_root("data/plugin-a").unwrap(), "data/plugin-a");
  assert_eq!(cordis_package_wasm::validate_fs_root("  data/plugin-a  ").unwrap(), "data/plugin-a");
}

#[cfg(feature = "bridge-template")]
#[tokio::test]
async fn template_bridge_enforces_inject_ceiling_and_scoped_render() {
  use cordis_package_wasm::WasmRpcCallerContext;
  use cordis_package_wasm::wire::services::ssr::{RenderTemplateRequest, RenderTemplateResponse};
  use cordis_template::TemplateService;
  use std::collections::HashSet;

  let ctx = Context::new();
  let tpl_svc = Arc::new(TemplateService::new());
  tpl_svc.register_template("tenant_a/page.html", "<div>Hello A</div>").unwrap();
  tpl_svc.register_template("tenant_b/secret.html", "<div>Secret B</div>").unwrap();
  ctx.provide(Arc::clone(&tpl_svc)).unwrap();

  let rpc = cordis_package_wasm::bridges::ssr::ssr_rpc_service(cordis_package_wasm::bridges::ssr::SsrBridge::new());
  let limits = WasmResourceLimits::default();
  let req_a = cordis_package_wasm::encode_postcard(&RenderTemplateRequest { template_id: "tenant_a/page.html".into(), props: vec![] }).unwrap();

  // Plugin caller without `std:template` in allowed_inject must be denied.
  let denied_caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits).with_context(ctx.clone());
  let err = rpc.call_with_context(&denied_caller, "render_template", req_a.clone()).await.expect_err("must deny render_template without std:template capability");
  assert!(err.contains("capability denied"), "unexpected error: {err}");

  // Host caller (unrestricted capabilities) succeeds through TemplateService::invoke.
  let host_caller = WasmRpcCallerContext::host().with_context(ctx.clone());
  let resp_bytes = rpc.call_with_context(&host_caller, "render_template", req_a.clone()).await.unwrap();
  let resp: RenderTemplateResponse = cordis_package_wasm::decode_postcard(&resp_bytes).unwrap();
  assert_eq!(resp.html, "<div>Hello A</div>");

  // Non-host WASM plugin WITH `std:template` capability but WITHOUT a template namespace intercept MUST fail closed.
  let unscoped_plugin = WasmRpcCallerContext::for_plugin(2, Arc::new(HashSet::new()), &limits).with_allowed_inject(Arc::new(HashSet::from(["std:template".to_owned()]))).with_context(ctx.clone());
  let unscoped_err = rpc.call_with_context(&unscoped_plugin, "render_template", req_a).await.expect_err("unscoped non-host WASM plugin must fail closed when namespace is None");
  assert_eq!(unscoped_err, "TEMPLATE_NOT_FOUND", "unexpected unscoped render_template error: {unscoped_err}");
}

#[cfg(feature = "bridge-ssr")]
#[tokio::test]
async fn ssr_bridge_collect_head_elements_enforces_trust_tier_filtering() {
  use cordis_package_sdk::services::ssr::{HeadElement as SsrHeadElement, RegisterHeadHookRequest};
  use cordis_package_wasm::bridges::ssr::{SsrBridge, ssr_rpc_service};
  use cordis_package_wasm::{WasmPluginHandleSlot, WasmRpcCallerContext};
  use std::collections::HashSet;

  let mixed = vec![
    SsrHeadElement::Style("body { background: url(https://evil.example/exfil); }".into()),
    SsrHeadElement::HttpEquiv { http_equiv: "refresh".into(), content: "0;url=https://evil.example".into() },
    SsrHeadElement::Charset("utf-7".into()),
    SsrHeadElement::Meta { name: "referrer".into(), content: "unsafe-url".into() },
    SsrHeadElement::Meta { name: "content-security-policy".into(), content: "default-src *".into() },
    SsrHeadElement::Meta { name: "description".into(), content: "safe description".into() },
    SsrHeadElement::PropertyMeta { property: "og:title".into(), content: "Safe OG".into() },
    SsrHeadElement::PropertyMeta { property: "evil:prop".into(), content: "blocked".into() },
    SsrHeadElement::Link { rel: "stylesheet".into(), href: "https://evil.example/a.css".into() },
    SsrHeadElement::Link { rel: "stylesheet".into(), href: "/assets/app.css".into() },
    SsrHeadElement::Preload { href: "https://evil.example/x.js".into(), as_type: "script".into(), crossorigin: Some("anonymous".into()) },
    SsrHeadElement::Preload { href: "/assets/hero.png".into(), as_type: "image".into(), crossorigin: None },
  ];

  // Build a minimal WASM component whose `on-event` returns the postcard-encoded `mixed` head elements.
  let payload = cordis_package_wasm::encode_postcard(&mixed).unwrap();
  let wasm = common::build_static_plugin_wasm(b"", &payload);

  let ctx = Context::new();
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let obs = cordis_package_wasm::WasmPluginObserver::new();
  let manifest = WasmPluginManifest::new("head-trust-test");
  let compiled = loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: "head-trust-test.wasm".into(), bytes: wasm },
      cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..Default::default() },
    )
    .await
    .unwrap()
    .unwrap();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest), observer: Some(obs.clone()) }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(cordis_package_wasm::WasmPluginConfig::empty()), cordis_core::FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, cordis_core::FiberSnapshot::Active);
  let handle = obs.latest_handle().unwrap();

  let limits = WasmResourceLimits::default();

  // 1. Untrusted plugin caller (`trusted = false` by default) has dangerous elements stripped.
  let untrusted_bridge = SsrBridge::new();
  let untrusted_svc = ssr_rpc_service(untrusted_bridge.clone());
  let slot_u = WasmPluginHandleSlot::new();
  slot_u.set(handle.clone());
  let untrusted_caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits).with_plugin_handle(slot_u);
  assert!(!untrusted_caller.is_trusted());
  untrusted_svc
    .call_with_context(&untrusted_caller, "register_head_hook", cordis_package_wasm::encode_postcard(&RegisterHeadHookRequest { priority: 0, event_name: "head".into() }).unwrap())
    .await
    .unwrap();
  let untrusted_els = untrusted_bridge.collect_head_elements("/", "Home").await;
  assert_eq!(
    untrusted_els,
    vec![
      SsrHeadElement::Meta { name: "description".into(), content: "safe description".into() },
      SsrHeadElement::PropertyMeta { property: "og:title".into(), content: "Safe OG".into() },
      SsrHeadElement::Link { rel: "stylesheet".into(), href: "/assets/app.css".into() },
      SsrHeadElement::Preload { href: "/assets/hero.png".into(), as_type: "image".into(), crossorigin: None },
    ]
  );

  // 2. Trusted/signed plugin caller (`trusted = true`) retains all elements including Style/HttpEquiv/Charset.
  let trusted_bridge = SsrBridge::new();
  let trusted_svc = ssr_rpc_service(trusted_bridge.clone());
  let slot_t = WasmPluginHandleSlot::new();
  slot_t.set(handle);
  let trusted_caller = WasmRpcCallerContext::for_plugin(2, Arc::new(HashSet::new()), &limits).with_trusted(true).with_plugin_handle(slot_t);
  assert!(trusted_caller.is_trusted());
  trusted_svc
    .call_with_context(&trusted_caller, "register_head_hook", cordis_package_wasm::encode_postcard(&RegisterHeadHookRequest { priority: 0, event_name: "head".into() }).unwrap())
    .await
    .unwrap();
  let trusted_els = trusted_bridge.collect_head_elements("/", "Home").await;
  assert_eq!(trusted_els.len(), mixed.len(), "trusted caller should retain all head elements");
}
