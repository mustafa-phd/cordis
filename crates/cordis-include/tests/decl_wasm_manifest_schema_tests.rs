#![forbid(unsafe_code)]

use cordis_include::decl_wasm_manifest_schema;
use cordis_spec::{ConfigValue, SchemaType};

const ALL_EXPECTED_MANIFEST_FIELDS: &[&str] = &[
    "inject",
    "events",
    "allowed_events",
    "allowed_outbound_hosts",
    "allowedOutboundHosts",
    "allowed_env",
    "allowedEnv",
    "allowed_kv_stores",
    "allowedKvStores",
    "allowed_variables",
    "allowedVariables",
    "fs_root",
    "fsRoot",
    "profile",
    "limits",
    "wasi",
    "config_schema",
    "configSchema",
    "blake3",
    "expected_blake3",
    "sha256",
    "expected_sha256",
    "signature",
];

#[test]
fn decl_wasm_manifest_schema_is_strict_static_and_complete() {
    let schema = decl_wasm_manifest_schema();
    // Static OnceLock returns the exact same pointer on repeated calls.
    assert!(std::ptr::eq(schema, decl_wasm_manifest_schema()));

    let SchemaType::Object { fields, strict } = schema else {
        panic!("expected SchemaType::Object");
    };
    assert!(
        *strict,
        "decl_wasm_manifest_schema must enforce strict mode (additionalProperties: false)"
    );

    for key in ALL_EXPECTED_MANIFEST_FIELDS {
        assert!(
            fields.contains_key(*key),
            "expected field `{key}` in decl_wasm_manifest_schema()"
        );
    }
    assert!(
        !fields.contains_key("fs_allow"),
        "unused `fs_allow` must not be present"
    );
    assert!(
        !fields.contains_key("fs_deny"),
        "unused `fs_deny` must not be present"
    );
}

#[test]
fn decl_wasm_manifest_schema_validates_valid_manifests_and_rejects_unknown_fields() {
    let schema = decl_wasm_manifest_schema();

    let valid = ConfigValue::object(vec![
        (
            "inject".to_owned(),
            ConfigValue::Array(vec![ConfigValue::String("logger".to_owned())]),
        ),
        (
            "events".to_owned(),
            ConfigValue::String("app:ready".to_owned()),
        ),
        (
            "allowedOutboundHosts".to_owned(),
            ConfigValue::Array(vec![ConfigValue::String("example.com".to_owned())]),
        ),
        (
            "allowed_env".to_owned(),
            ConfigValue::Array(vec![ConfigValue::String("APP_ENV".to_owned())]),
        ),
        (
            "allowedKvStores".to_owned(),
            ConfigValue::String("cache".to_owned()),
        ),
        (
            "allowed_variables".to_owned(),
            ConfigValue::String("region".to_owned()),
        ),
        (
            "fsRoot".to_owned(),
            ConfigValue::String("./data".to_owned()),
        ),
        (
            "profile".to_owned(),
            ConfigValue::String("polyglot".to_owned()),
        ),
        (
            "limits".to_owned(),
            ConfigValue::object(vec![
                ("max_memory_bytes".to_owned(), ConfigValue::Int(16_777_216)),
                ("init_fuel".to_owned(), ConfigValue::Int(1_000_000)),
            ]),
        ),
        (
            "wasi".to_owned(),
            ConfigValue::object(vec![
                (
                    "stdio_mode".to_owned(),
                    ConfigValue::String("bounded_logger".to_owned()),
                ),
                ("allow_stdout".to_owned(), ConfigValue::Bool(true)),
                (
                    "env".to_owned(),
                    ConfigValue::object(vec![(
                        "KEY".to_owned(),
                        ConfigValue::String("VAL".to_owned()),
                    )]),
                ),
                (
                    "args".to_owned(),
                    ConfigValue::Array(vec![ConfigValue::String("--flag".to_owned())]),
                ),
            ]),
        ),
        (
            "configSchema".to_owned(),
            ConfigValue::object(vec![("strict".to_owned(), ConfigValue::Bool(true))]),
        ),
        (
            "expected_blake3".to_owned(),
            ConfigValue::String("0".repeat(64)),
        ),
        (
            "expected_sha256".to_owned(),
            ConfigValue::String("a".repeat(64)),
        ),
        (
            "signature".to_owned(),
            ConfigValue::object(vec![
                (
                    "algorithm".to_owned(),
                    ConfigValue::String("ml-dsa-65".to_owned()),
                ),
                (
                    "publicKey".to_owned(),
                    ConfigValue::String("deadbeef".to_owned()),
                ),
                (
                    "signature".to_owned(),
                    ConfigValue::String("cafebabe".to_owned()),
                ),
            ]),
        ),
    ]);
    assert!(
        schema.validate(&valid).is_ok(),
        "valid manifest must pass schema validation: {:?}",
        schema.validate(&valid)
    );

    let unknown = ConfigValue::object(vec![(
        "fs_allow".to_owned(),
        ConfigValue::String("./data".to_owned()),
    )]);
    assert!(
        schema.validate(&unknown).is_err(),
        "unknown field `fs_allow` must be rejected"
    );
}

#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
mod sidecar_manifest_tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use cordis_core::Context;
    use cordis_core::integrity::{ML_DSA_65_SEED_LEN, MlDsa65Keypair};
    use cordis_fs::memory::{MemoryFs, MemoryTree};
    use cordis_fs::{Fs, FsProvider};
    use cordis_include::{ComponentMap, Include, IncludeConfig};
    use cordis_package_wasm::{
        WasmConfigFieldType, WasmConfigSchema, WasmPluginLoader, WasmPluginManifest,
        WasmTrustPolicy, WasmTrustStore, encode_postcard, ml_dsa_65_signature_verifier,
        sign_manifest_ml_dsa_65_signature_deterministic,
    };

    static NEXT_ID: AtomicU64 = AtomicU64::new(1);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path =
                std::env::temp_dir().join(format!("cordis-include-sidecar-{prefix}-{pid}-{id}"));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn build_minimal_echo_component_wasm() -> Vec<u8> {
        let wat = r#"
(component
  (core module $impl_mod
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
    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (local.get $cfg_ptr))
      (i32.store (i32.const 264) (local.get $cfg_len))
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
"#;
        wat::parse_str(wat).expect("valid echo component WAT")
    }

    fn make_mem_fs(yaml: String) -> (Fs, Arc<MemoryFs>) {
        let mut tree = BTreeMap::new();
        tree.insert("cordis.yml".to_owned(), MemoryTree::text(yaml));
        let mem = Arc::new(MemoryFs::new());
        mem.populate("memory:///", &tree).unwrap();
        let fs = Fs::new();
        let guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>);
        std::mem::forget(guard);
        (fs, mem)
    }

    #[tokio::test]
    async fn declarative_wasm_loads_wasm_postcard_and_manifest_postcard_sidecars_and_rejects_malformed()
     {
        let temp = TempDir::new("load-both");
        let wasm_bytes = build_minimal_echo_component_wasm();

        // 1. `.wasm.postcard` sidecar enforces config_schema and capabilities.
        let wasm_a = temp.path.join("alpha.wasm");
        std::fs::write(&wasm_a, &wasm_bytes).unwrap();
        let sidecar_a = WasmPluginManifest::new("alpha-sidecar")
            .with_allowed_events(["sidecar:ping"])
            .with_config_schema(WasmConfigSchema::new().with_strict(true).with_field(
                "greeting",
                WasmConfigFieldType::String,
                true,
            ));
        std::fs::write(
            temp.path.join("alpha.wasm.postcard"),
            encode_postcard(&sidecar_a).unwrap(),
        )
        .unwrap();

        // Missing required field declared only in sidecar must fail pre-validation.
        let bad_yaml = format!(
            "- id: alpha\n  name: {}\n  config:\n    wrong: 1\n",
            wasm_a.display()
        );
        let (fs_bad, _) = make_mem_fs(bad_yaml);
        let loader_bad = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
        let err = Include::start_with_wasm_loader(
            Context::new(),
            fs_bad,
            IncludeConfig {
                path: "memory:///cordis.yml".to_owned(),
                watch: false,
                ..IncludeConfig::default()
            },
            ComponentMap::new(),
            loader_bad,
            None,
        )
        .await
        .err()
        .expect("invalid config against sidecar schema must fail");
        assert!(
            err.to_string().contains("INVALID_WASM_CONFIG"),
            "expected INVALID_WASM_CONFIG, got: {err}"
        );

        // Valid config passes and records sidecar manifest.
        let ok_yaml = format!(
            "- id: alpha\n  name: {}\n  config:\n    greeting: \"hello\"\n",
            wasm_a.display()
        );
        let (fs_ok, _) = make_mem_fs(ok_yaml);
        let loader_ok = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
        let include = Include::start_with_wasm_loader(
            Context::new(),
            fs_ok,
            IncludeConfig {
                path: "memory:///cordis.yml".to_owned(),
                watch: false,
                ..IncludeConfig::default()
            },
            ComponentMap::new(),
            loader_ok,
            None,
        )
        .await
        .unwrap();
        include.settle().await.unwrap();
        let canonical_a = std::fs::canonicalize(&wasm_a).unwrap();
        let active_a = include
            .wasm_plugins()
            .get(&canonical_a)
            .expect("active alpha plugin");
        assert!(active_a.manifest.allowed_events.contains("sidecar:ping"));
        assert!(active_a.manifest.config_schema.is_some());
        include.dispose().await.unwrap();

        // 2. `.manifest.postcard` sidecar works when `.wasm.postcard` is absent.
        let wasm_b = temp.path.join("beta.wasm");
        std::fs::write(&wasm_b, &wasm_bytes).unwrap();
        let sidecar_b = WasmPluginManifest::new("beta-sidecar")
            .with_allowed_events(["beta:ready"])
            .with_config_schema(WasmConfigSchema::new().with_field(
                "port",
                WasmConfigFieldType::Int,
                true,
            ));
        std::fs::write(
            temp.path.join("beta.manifest.postcard"),
            encode_postcard(&sidecar_b).unwrap(),
        )
        .unwrap();
        let yaml_b = format!(
            "- id: beta\n  name: {}\n  config:\n    port: 8080\n",
            wasm_b.display()
        );
        let (fs_b, _) = make_mem_fs(yaml_b);
        let loader_b = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
        let include_b = Include::start_with_wasm_loader(
            Context::new(),
            fs_b,
            IncludeConfig {
                path: "memory:///cordis.yml".to_owned(),
                watch: false,
                ..IncludeConfig::default()
            },
            ComponentMap::new(),
            loader_b,
            None,
        )
        .await
        .unwrap();
        include_b.settle().await.unwrap();
        let canonical_b = std::fs::canonicalize(&wasm_b).unwrap();
        let active_b = include_b
            .wasm_plugins()
            .get(&canonical_b)
            .expect("active beta plugin");
        assert!(active_b.manifest.allowed_events.contains("beta:ready"));
        include_b.dispose().await.unwrap();

        // 3. Malformed sidecar fails with INVALID_WASM_MANIFEST instead of silently falling back.
        let wasm_c = temp.path.join("broken.wasm");
        std::fs::write(&wasm_c, &wasm_bytes).unwrap();
        std::fs::write(
            temp.path.join("broken.wasm.postcard"),
            b"corrupt-postcard-sidecar",
        )
        .unwrap();
        let yaml_c = format!("- id: broken\n  name: {}\n", wasm_c.display());
        let (fs_c, _) = make_mem_fs(yaml_c);
        let loader_c = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
        let err_c = Include::start_with_wasm_loader(
            Context::new(),
            fs_c,
            IncludeConfig {
                path: "memory:///cordis.yml".to_owned(),
                watch: false,
                ..IncludeConfig::default()
            },
            ComponentMap::new(),
            loader_c,
            None,
        )
        .await
        .err()
        .expect("malformed sidecar must fail with INVALID_WASM_MANIFEST");
        assert!(
            err_c.to_string().contains("INVALID_WASM_MANIFEST"),
            "expected INVALID_WASM_MANIFEST, got: {err_c}"
        );
    }

    #[tokio::test]
    async fn declarative_wasm_signed_sidecar_rejects_inline_tamper_and_unsigned_preserves_schema() {
        let temp = TempDir::new("signed-precedence");
        let wasm_bytes = build_minimal_echo_component_wasm();
        let wasm_path = temp.path.join("signed.wasm");
        std::fs::write(&wasm_path, &wasm_bytes).unwrap();

        let kp = MlDsa65Keypair::from_seed(&[0x77u8; ML_DSA_65_SEED_LEN]);
        let trust_store = Arc::new(WasmTrustStore::new().with_key(kp.public_key().clone()));

        let mut signed_manifest = WasmPluginManifest::new("signed-plugin")
            .with_allowed_events(["signed:ok"])
            .with_config_schema(WasmConfigSchema::new().with_strict(true).with_field(
                "token",
                WasmConfigFieldType::String,
                true,
            ));
        let sig = sign_manifest_ml_dsa_65_signature_deterministic(
            kp.secret_key(),
            &wasm_bytes,
            &signed_manifest,
        )
        .unwrap();
        signed_manifest.signature = Some(sig);
        std::fs::write(
            temp.path.join("signed.wasm.postcard"),
            encode_postcard(&signed_manifest).unwrap(),
        )
        .unwrap();

        // 1. Clean inline YAML (no conflicting signed overrides) verifies and activates.
        let clean_yaml = format!(
            "- id: signed-instance\n  name: {}\n  config:\n    token: \"abc\"\n",
            wasm_path.display()
        );
        let (fs_clean, _) = make_mem_fs(clean_yaml);
        let strict_loader = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_policy(WasmTrustPolicy::Strict)
            .with_trust_store((*trust_store).clone())
            .with_signature_verifier(ml_dsa_65_signature_verifier(Arc::clone(&trust_store)));
        let include = Include::start_with_wasm_loader(
            Context::new(),
            fs_clean,
            IncludeConfig {
                path: "memory:///cordis.yml".to_owned(),
                watch: false,
                ..IncludeConfig::default()
            },
            ComponentMap::new(),
            strict_loader,
            None,
        )
        .await
        .unwrap();
        include.settle().await.unwrap();
        let canonical = std::fs::canonicalize(&wasm_path).unwrap();
        let active = include
            .wasm_plugins()
            .get(&canonical)
            .expect("signed plugin active");
        assert!(active.manifest.allowed_events.contains("signed:ok"));
        include.dispose().await.unwrap();

        // 2. Inline YAML trying to alter signed `events` or `config_schema` is rejected.
        let tamper_events_yaml = format!(
            "- id: signed-instance\n  name: {}\n  events:\n    - \"evil:escalated\"\n  config:\n    token: \"abc\"\n",
            wasm_path.display()
        );
        let tamper_schema_yaml = format!(
            "- id: signed-instance\n  name: {}\n  config_schema:\n    strict: false\n  config:\n    token: \"abc\"\n",
            wasm_path.display()
        );
        for (label, yaml) in [
            ("alter events", tamper_events_yaml),
            ("alter config_schema", tamper_schema_yaml),
        ] {
            let (fs_tamper, _) = make_mem_fs(yaml);
            let loader = WasmPluginLoader::with_defaults()
                .unwrap()
                .with_trust_policy(WasmTrustPolicy::Strict)
                .with_trust_store((*trust_store).clone())
                .with_signature_verifier(ml_dsa_65_signature_verifier(Arc::clone(&trust_store)));
            let err = Include::start_with_wasm_loader(
                Context::new(),
                fs_tamper,
                IncludeConfig {
                    path: "memory:///cordis.yml".to_owned(),
                    watch: false,
                    ..IncludeConfig::default()
                },
                ComponentMap::new(),
                loader,
                None,
            )
            .await
            .err()
            .unwrap_or_else(|| panic!("{label} on signed sidecar must fail"));
            assert!(
                err.to_string().contains("INVALID_WASM_MANIFEST"),
                "expected INVALID_WASM_MANIFEST for {label}, got: {err}"
            );
        }

        // 3. Unsigned sidecar allows inline YAML to override events while preserving config_schema.
        let unsigned_wasm = temp.path.join("unsigned.wasm");
        std::fs::write(&unsigned_wasm, &wasm_bytes).unwrap();
        let unsigned_sidecar = WasmPluginManifest::new("unsigned-plugin")
            .with_allowed_events(["sidecar:orig"])
            .with_config_schema(WasmConfigSchema::new().with_strict(true).with_field(
                "required_key",
                WasmConfigFieldType::String,
                true,
            ));
        std::fs::write(
            temp.path.join("unsigned.wasm.postcard"),
            encode_postcard(&unsigned_sidecar).unwrap(),
        )
        .unwrap();

        let merge_yaml = format!(
            "- id: unsigned\n  name: {}\n  events:\n    - \"inline:override\"\n  config:\n    required_key: \"present\"\n",
            unsigned_wasm.display()
        );
        let (fs_merge, _) = make_mem_fs(merge_yaml);
        let loader_merge = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
        let inc_merge = Include::start_with_wasm_loader(
            Context::new(),
            fs_merge,
            IncludeConfig {
                path: "memory:///cordis.yml".to_owned(),
                watch: false,
                ..IncludeConfig::default()
            },
            ComponentMap::new(),
            loader_merge,
            None,
        )
        .await
        .unwrap();
        inc_merge.settle().await.unwrap();
        let canonical_u = std::fs::canonicalize(&unsigned_wasm).unwrap();
        let active_u = inc_merge
            .wasm_plugins()
            .get(&canonical_u)
            .expect("unsigned merged plugin active");
        assert!(active_u.manifest.allowed_events.contains("inline:override"));
        assert!(!active_u.manifest.allowed_events.contains("sidecar:orig"));
        assert!(
            active_u.manifest.config_schema.is_some(),
            "sidecar config_schema must be preserved when omitted from inline YAML"
        );
        inc_merge.dispose().await.unwrap();
    }

    #[tokio::test]
    async fn declarative_wasm_hot_reload_loads_updated_sidecar_manifest() {
        let temp = TempDir::new("hot-reload-sidecar");
        let wasm_bytes = build_minimal_echo_component_wasm();
        let wasm_path = temp.path.join("reloadable.wasm");
        let sidecar_path = temp.path.join("reloadable.wasm.postcard");
        std::fs::write(&wasm_path, &wasm_bytes).unwrap();

        let sidecar_v1 = WasmPluginManifest::new("reloadable")
            .with_allowed_events(["v1:evt"])
            .with_config_schema(WasmConfigSchema::new().with_strict(true).with_field(
                "greeting",
                WasmConfigFieldType::String,
                true,
            ));
        std::fs::write(&sidecar_path, encode_postcard(&sidecar_v1).unwrap()).unwrap();

        let yaml_v1 = format!(
            "- id: reloadable\n  name: {}\n  config:\n    greeting: \"v1\"\n",
            wasm_path.display()
        );
        let (fs, mem) = make_mem_fs(yaml_v1);
        let loader = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
        let include = Include::start_with_wasm_loader(
            Context::new(),
            fs,
            IncludeConfig {
                path: "memory:///cordis.yml".to_owned(),
                watch: false,
                ..IncludeConfig::default()
            },
            ComponentMap::new(),
            loader,
            None,
        )
        .await
        .unwrap();
        include.settle().await.unwrap();

        let canonical = std::fs::canonicalize(&wasm_path).unwrap();
        assert!(
            include
                .wasm_plugins()
                .get(&canonical)
                .unwrap()
                .manifest
                .allowed_events
                .contains("v1:evt")
        );

        // Update sidecar on disk to require a new field `token` and event `v2:evt`.
        let sidecar_v2 = WasmPluginManifest::new("reloadable")
            .with_allowed_events(["v2:evt"])
            .with_config_schema(
                WasmConfigSchema::new()
                    .with_strict(true)
                    .with_field("greeting", WasmConfigFieldType::String, true)
                    .with_field("token", WasmConfigFieldType::String, true),
            );
        std::fs::write(&sidecar_path, encode_postcard(&sidecar_v2).unwrap()).unwrap();

        // Reloading with config missing `token` must fail against the updated sidecar schema.
        let yaml_missing_token = format!(
            "- id: reloadable\n  name: {}\n  config:\n    greeting: \"v2\"\n",
            wasm_path.display()
        );
        let mut tree_bad = BTreeMap::new();
        tree_bad.insert(
            "cordis.yml".to_owned(),
            MemoryTree::text(yaml_missing_token),
        );
        mem.populate("memory:///", &tree_bad).unwrap();
        let err = include
            .refresh()
            .await
            .expect_err("reload missing newly required sidecar field must fail");
        assert!(
            err.to_string().contains("INVALID_WASM_CONFIG"),
            "expected INVALID_WASM_CONFIG, got: {err}"
        );

        // Reloading with `token` present succeeds and picks up `v2:evt`.
        let yaml_v2 = format!(
            "- id: reloadable\n  name: {}\n  config:\n    greeting: \"v2\"\n    token: \"ok\"\n",
            wasm_path.display()
        );
        let mut tree_ok = BTreeMap::new();
        tree_ok.insert("cordis.yml".to_owned(), MemoryTree::text(yaml_v2));
        mem.populate("memory:///", &tree_ok).unwrap();
        include.refresh().await.unwrap();
        include.settle().await.unwrap();

        let active_v2 = include
            .wasm_plugins()
            .get(&canonical)
            .expect("reloaded plugin active");
        assert!(active_v2.manifest.allowed_events.contains("v2:evt"));
        assert!(!active_v2.manifest.allowed_events.contains("v1:evt"));

        include.dispose().await.unwrap();
    }
}
