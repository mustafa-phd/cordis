use cordis_cli::runtime::include::decl_wasm_manifest_schema;
use cordis_spec::SchemaType;

#[test]
fn decl_wasm_manifest_schema_is_object() {
  assert!(matches!(decl_wasm_manifest_schema(), SchemaType::Object { .. }));
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod wasm_host_tests {
  use std::sync::Arc;

  use cordis_cli::runtime::include::{ComponentMap, ConfigValue, Include, IncludeConfig, IncludeError, lower_config_value_to_entries, parse_decl_wasm_manifest, validate_decl_wasm_config};
  use cordis_core::Context;
  use cordis_fs::{Fs, FsProvider, LocalFs, MountGuard};
  use cordis_package_wasm::{
    WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema, WasmManifestLimits, WasmManifestSignature, WasmPluginLoader, WasmPluginManifest, WasmResourceProfile, WasmTrustPolicy,
    WasmWasiPolicy, WasmWasiStdioMode,
  };
  use url::Url;

  struct TempDir(crate::common::TempDir);

  impl TempDir {
    fn new(prefix: &str) -> Self {
      Self(crate::common::TempDir::new(prefix))
    }
    fn fs(&self) -> (Fs, MountGuard) {
      let url = Url::from_directory_path(self.0.path()).expect("dir url");
      let fs = Fs::with_base_url(url).expect("fs with base");
      let guard = fs.mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).expect("mount local fs");
      (fs, guard)
    }
  }

  fn minimal_component_wasm() -> Vec<u8> {
    let wat = r#"
(component
  (core module $m
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get 2) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get 3)))
      (local.get $ptr)
    )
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
  (core instance $i (instantiate $m))
  (alias core export $i "memory" (core memory $mem))
  (alias core export $i "realloc" (core func $realloc))
  (func $apply (param "config" (list u8)) (result (result (error string)))
    (canon lift (core func $i "apply") (memory $mem) (realloc $realloc)))
  (func $on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string)))
    (canon lift (core func $i "on-event") (memory $mem) (realloc $realloc)))
  (func $on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $i "on-call") (memory $mem) (realloc $realloc)))
  (func $dispose
    (canon lift (core func $i "dispose") (memory $mem) (realloc $realloc)))
  (instance $g
    (export "apply" (func $apply))
    (export "on-event" (func $on_event))
    (export "on-call" (func $on_call))
    (export "dispose" (func $dispose))
  )
  (export "cordis:plugin/guest@1.0.0" (instance $g))
)
"#;
    wat::parse_str(wat).expect("valid minimal component WAT")
  }

  fn obj(entries: impl IntoIterator<Item = (&'static str, ConfigValue)>) -> ConfigValue {
    ConfigValue::object(entries.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<Vec<_>>())
  }

  #[test]
  fn parses_manifest_and_validates_config_schema() {
    let decl = obj([
      ("id", ConfigValue::String("w1".into())),
      ("name", ConfigValue::String("./p.wasm".into())),
      ("inject", ConfigValue::Array(vec![ConfigValue::String("logger".into())])),
      ("events", ConfigValue::String("app/ping".into())),
      ("config_schema", obj([("strict", ConfigValue::Bool(true)), ("fields", obj([("token", obj([("type", ConfigValue::String("string".into())), ("required", ConfigValue::Bool(true))]))]))])),
    ]);
    let manifest = parse_decl_wasm_manifest(&decl).expect("valid manifest");
    assert!(manifest.inject.contains("logger"));
    assert!(manifest.allowed_events.contains("app/ping"));
    let schema = manifest.config_schema.as_ref().expect("schema");

    let ok_cfg = obj([("token", ConfigValue::String("abc".into()))]);
    validate_decl_wasm_config("./p.wasm", Some(&ok_cfg), schema).expect("valid config");
    assert_eq!(lower_config_value_to_entries(&ok_cfg).expect("lower").len(), 1);

    let bad_cfg = obj([("token", ConfigValue::Int(123))]);
    assert!(validate_decl_wasm_config("./p.wasm", Some(&bad_cfg), schema).is_err());
    assert!(validate_decl_wasm_config("./p.wasm", Some(&ConfigValue::String("not-an-object".into())), schema).is_err());
    assert!(validate_decl_wasm_config("./p.wasm", Some(&ConfigValue::Array(vec![ConfigValue::Int(1)])), schema).is_err());
  }

  #[tokio::test]
  async fn loads_executes_and_unloads_real_wasm_plugin_with_ledger() {
    let ws = TempDir::new("exec");
    std::fs::write(ws.0.path().join("plugin.wasm"), minimal_component_wasm()).expect("write wasm");
    std::fs::write(ws.0.path().join("cordis.yml"), "- id: w1\n  name: ./plugin.wasm\n  config:\n    greeting: hi\n").expect("write yml");

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Minimal).expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_module_root(ws.0.path());
    let (fs, _mount) = ws.fs();
    let inc = Include::start_with_wasm_loader(ctx, fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new(), loader).await.expect("start with wasm");
    inc.settle().await.expect("settle wasm");

    let table = inc.wasm_plugins();
    assert_eq!(table.all().len(), 1);
    assert!(table.get(&ws.0.path().join("plugin.wasm")).is_some());
    table.verify_ledger().expect("wasm ledger valid");

    inc.dispose().await.expect("dispose");
    assert!(table.all().is_empty());
    table.verify_ledger().expect("wasm ledger valid after unload");
  }

  #[tokio::test]
  async fn rejects_wasm_path_traversal_absolute_file_url_and_symlink_escape() {
    let ws = TempDir::new("confine");
    let outside = TempDir::new("outside");
    let outside_wasm = outside.0.path().join("escape.wasm");
    std::fs::write(&outside_wasm, minimal_component_wasm()).expect("write outside wasm");

    for bad_spec in ["../outside/escape.wasm", outside_wasm.to_string_lossy().as_ref(), &format!("file://{}", outside_wasm.display())] {
      std::fs::write(ws.0.path().join("cordis.yml"), format!("- id: bad\n  name: {bad_spec:?}\n")).expect("write yml");
      let (fs, _mount) = ws.fs();
      let err = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().expect("must reject escaped wasm path");
      assert!(matches!(err, IncludeError::Host(ref h) if h.code == "WASM_PATH_OUTSIDE_BASE_DIR"), "for {bad_spec}, got: {err:?}");
    }

    #[cfg(unix)]
    {
      let link_path = ws.0.path().join("link.wasm");
      std::os::unix::fs::symlink(&outside_wasm, &link_path).expect("create symlink");
      std::fs::write(ws.0.path().join("cordis.yml"), "- id: bad-sym\n  name: ./link.wasm\n").expect("write yml");
      let (fs, _mount) = ws.fs();
      let err = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().expect("must reject symlink escape");
      assert!(matches!(err, IncludeError::Host(ref h) if h.code == "WASM_PATH_OUTSIDE_BASE_DIR"), "got: {err:?}");
    }
  }

  #[tokio::test]
  async fn rejects_inline_override_of_signed_sidecar_manifest() {
    let ws = TempDir::new("signed-sidecar");
    std::fs::write(ws.0.path().join("signed.wasm"), minimal_component_wasm()).expect("write wasm");
    let mut sidecar = WasmPluginManifest::new("signed-plugin");
    sidecar.allowed_events.insert("safe/event".into());
    sidecar.signature = Some(WasmManifestSignature { algorithm: "ed25519".into(), public_key: vec![0u8; 32], signature: vec![1u8; 64] });
    let bytes = postcard::to_allocvec(&sidecar).expect("encode sidecar");
    std::fs::write(ws.0.path().join("signed.wasm.postcard"), bytes).expect("write sidecar");
    std::fs::write(ws.0.path().join("cordis.yml"), "- id: s1\n  name: ./signed.wasm\n  events:\n    - evil/event\n").expect("write yml");

    let (fs, _mount) = ws.fs();
    let err =
      Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().expect("must reject inline override of signed sidecar");
    assert!(matches!(err, IncludeError::Host(ref h) if h.code == "INVALID_WASM_MANIFEST" && h.message.contains("signed sidecar")), "got: {err:?}");
  }

  #[test]
  fn parses_shorthand_config_schema_numeric_types_and_defaults() {
    let decl = obj([
      ("id", ConfigValue::String("schema-plugin".into())),
      ("name", ConfigValue::String("./schema.wasm".into())),
      (
        "config_schema",
        obj([
          ("label", ConfigValue::String("str".into())),
          ("count", ConfigValue::String("i64".into())),
          ("ratio", ConfigValue::String("f64".into())),
          ("amount", ConfigValue::String("number".into())),
          ("score", ConfigValue::String("num".into())),
          ("enabled", ConfigValue::String("boolean".into())),
          ("tags", ConfigValue::String("list".into())),
          ("meta", ConfigValue::String("map".into())),
          ("retries", obj([("type", ConfigValue::String("integer".into())), ("required", ConfigValue::Bool(true)), ("secret", ConfigValue::Bool(true)), ("default", ConfigValue::Int(3))])),
          ("prefix", obj([("type", ConfigValue::String("string".into())), ("default", ConfigValue::String("ok".into()))])),
          (
            "nested",
            obj([("type", ConfigValue::String("object".into())), ("default", obj([("items", ConfigValue::Array(vec![ConfigValue::Int(1), ConfigValue::Bool(true), ConfigValue::Float(2.5)]))]))]),
          ),
        ]),
      ),
    ]);

    let manifest = parse_decl_wasm_manifest(&decl).expect("parse shorthand config_schema");
    let schema = manifest.config_schema.as_ref().expect("config_schema");
    assert!(!schema.strict);
    assert_eq!(schema.fields["label"].field_type, WasmConfigFieldType::String);
    assert_eq!(schema.fields["count"].field_type, WasmConfigFieldType::Int);
    assert_eq!(schema.fields["ratio"].field_type, WasmConfigFieldType::Float);
    assert_eq!(schema.fields["amount"].field_type, WasmConfigFieldType::Number);
    assert_eq!(schema.fields["score"].field_type, WasmConfigFieldType::Number);
    assert_eq!(schema.fields["enabled"].field_type, WasmConfigFieldType::Bool);
    assert_eq!(schema.fields["tags"].field_type, WasmConfigFieldType::Array);
    assert_eq!(schema.fields["meta"].field_type, WasmConfigFieldType::Object);

    let retries = &schema.fields["retries"];
    assert_eq!(retries.field_type, WasmConfigFieldType::Int);
    assert!(retries.required);
    assert!(retries.secret);
    assert_eq!(retries.default, Some(ConfigValue::Int(3)));
    assert_eq!(schema.fields["prefix"].default, Some(ConfigValue::String("ok".into())));
    assert!(matches!(schema.fields["nested"].default, Some(ConfigValue::Object(_))));

    // `retries` is required but has a non-null default, so omitting it is valid;
    // `number`/`num` accept both int and float, while `i64` rejects float.
    let valid_cfg = obj([("count", ConfigValue::Int(10)), ("ratio", ConfigValue::Float(1.5)), ("amount", ConfigValue::Int(42)), ("score", ConfigValue::Float(9.25))]);
    validate_decl_wasm_config("./schema.wasm", Some(&valid_cfg), schema).expect("valid numeric config");

    let bad_int_cfg = obj([("count", ConfigValue::Float(1.5))]);
    assert!(validate_decl_wasm_config("./schema.wasm", Some(&bad_int_cfg), schema).is_err());
  }

  #[test]
  fn parses_camel_case_aliases_inject_map_hex_signature_and_null_stripping() {
    let blake3_upper = "A".repeat(64);
    let sha256_upper = "B".repeat(64);
    let decl = obj([
      ("id", ConfigValue::String("alias-plugin".into())),
      ("name", ConfigValue::String("./alias.wasm".into())),
      ("inject", obj([(" logger ", ConfigValue::Bool(true)), ("disabled", ConfigValue::Bool(false)), ("ignored", ConfigValue::Null), ("fs", obj([("required", ConfigValue::Bool(true))]))])),
      ("allowed_events", ConfigValue::Array(vec![ConfigValue::String(" app/a ".into()), ConfigValue::String("   ".into())])),
      ("allowedOutboundHosts", ConfigValue::String("api.example.com".into())),
      ("allowedEnv", ConfigValue::Array(vec![ConfigValue::String("APP_ENV".into())])),
      ("allowedKvStores", ConfigValue::String("cache".into())),
      ("allowedVariables", ConfigValue::String("SITE_URL".into())),
      ("fsRoot", ConfigValue::String("plugins/alias".into())),
      ("profile", ConfigValue::String("standard".into())),
      ("limits", obj([("max_memory_bytes", ConfigValue::Int(1_048_576)), ("max_instances", ConfigValue::Null)])),
      (
        "wasi",
        obj([
          ("stdio_mode", ConfigValue::String("bounded_logger".into())),
          ("allow_stdout", ConfigValue::Null),
          ("allow_stderr", ConfigValue::Bool(true)),
          ("env", obj([("FOO", ConfigValue::String("bar".into()))])),
          ("args", ConfigValue::Array(vec![ConfigValue::String("--flag".into())])),
        ]),
      ),
      ("configSchema", obj([("strict", ConfigValue::Bool(true)), ("fields", obj([("mode", ConfigValue::String("string".into()))]))])),
      ("signature", obj([("algorithm", ConfigValue::String("ed25519".into())), ("publicKey", ConfigValue::String("0a0b0c0d".into())), ("signature", ConfigValue::String("deadbeef".into()))])),
      ("expected_blake3", ConfigValue::String(format!("  {blake3_upper}  "))),
      ("expected_sha256", ConfigValue::String(format!("  {sha256_upper}  "))),
    ]);

    let m = parse_decl_wasm_manifest(&decl).expect("parse aliased manifest");
    assert!(m.inject.contains("logger"));
    assert!(m.inject.contains("fs"));
    assert!(!m.inject.contains("disabled"));
    assert!(!m.inject.contains("ignored"));
    assert!(m.allowed_events.contains("app/a"));
    assert_eq!(m.allowed_events.len(), 1);
    assert!(m.allowed_outbound_hosts.contains("api.example.com"));
    assert!(m.allowed_env.contains("APP_ENV"));
    assert!(m.allowed_kv_stores.contains("cache"));
    assert!(m.allowed_variables.contains("SITE_URL"));
    assert_eq!(m.fs_root.as_deref(), Some("plugins/alias"));
    assert_eq!(m.profile, Some(WasmResourceProfile::Standard));
    assert_eq!(m.limits.as_ref().and_then(|l| l.max_memory_bytes), Some(1_048_576));
    assert_eq!(m.limits.as_ref().and_then(|l| l.max_instances), None);
    let wasi = m.wasi.as_ref().expect("wasi");
    assert_eq!(wasi.stdio_mode, WasmWasiStdioMode::BoundedLogger);
    assert!(!wasi.allow_stdout);
    assert!(wasi.allow_stderr);
    assert_eq!(wasi.env.get("FOO").map(String::as_str), Some("bar"));
    assert_eq!(wasi.args, vec!["--flag".to_owned()]);
    let schema = m.config_schema.as_ref().expect("config_schema");
    assert!(schema.strict);
    assert_eq!(schema.fields["mode"].field_type, WasmConfigFieldType::String);
    let sig = m.signature.as_ref().expect("signature");
    assert_eq!(sig.algorithm, "ed25519");
    assert_eq!(sig.public_key, vec![0x0a, 0x0b, 0x0c, 0x0d]);
    assert_eq!(sig.signature, vec![0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(m.expected_blake3.as_deref(), Some(blake3_upper.to_ascii_lowercase().as_str()));
    assert_eq!(m.expected_sha256.as_deref(), Some(sha256_upper.to_ascii_lowercase().as_str()));
  }

  #[test]
  fn rejects_unknown_limits_and_wasi_fields_and_invalid_hex_signature() {
    let bad_limits = obj([("name", ConfigValue::String("./bad.wasm".into())), ("limits", obj([("bogus_limit", ConfigValue::Int(10))]))]);
    let err = parse_decl_wasm_manifest(&bad_limits).expect_err("unknown limits field");
    assert!(err.to_string().contains("invalid wasm manifest"), "{err}");

    let bad_wasi = obj([("name", ConfigValue::String("./bad.wasm".into())), ("wasi", obj([("bogus_wasi", ConfigValue::Bool(true))]))]);
    let err = parse_decl_wasm_manifest(&bad_wasi).expect_err("unknown wasi field");
    assert!(err.to_string().contains("invalid wasm manifest"), "{err}");

    let bad_sig = obj([
      ("name", ConfigValue::String("./bad.wasm".into())),
      ("signature", obj([("algorithm", ConfigValue::String("ed25519".into())), ("publicKey", ConfigValue::String("zzzz".into())), ("signature", ConfigValue::String("deadbeef".into()))])),
    ]);
    let err = parse_decl_wasm_manifest(&bad_sig).expect_err("invalid hex signature");
    assert!(err.to_string().contains("invalid wasm manifest"), "{err}");

    let bad_schema = obj([("name", ConfigValue::String("./bad.wasm".into())), ("config_schema", obj([("x", ConfigValue::String("not_a_type".into()))]))]);
    assert!(parse_decl_wasm_manifest(&bad_schema).is_err());
  }

  #[tokio::test]
  async fn signed_sidecar_postcard_round_trip_and_fill_vs_override_semantics() {
    let ws = TempDir::new("signed-fill");
    let wasm_bytes = minimal_component_wasm();
    std::fs::write(ws.0.path().join("signed.wasm"), &wasm_bytes).expect("write wasm");

    let mut schema = WasmConfigSchema::new().with_strict(true);
    schema.fields.insert("retries".into(), WasmConfigFieldSchema::required(WasmConfigFieldType::Int).with_secret(true).with_default(ConfigValue::Int(5)));
    schema.fields.insert("weight".into(), WasmConfigFieldSchema::optional(WasmConfigFieldType::Number));

    let mut sidecar = WasmPluginManifest::new("signed-plugin")
      .with_limits(WasmManifestLimits { max_memory_bytes: Some(2 * 1024 * 1024), ..WasmManifestLimits::default() })
      .with_wasi(WasmWasiPolicy::bounded_logger().with_env("MODE", "prod").with_arg("--strict"))
      .with_config_schema(schema)
      .with_signature(WasmManifestSignature { algorithm: "ed25519".into(), public_key: vec![0xaa; 32], signature: vec![0xbb; 64] });
    sidecar.allowed_events.insert("safe/event".into());

    // Verify binary postcard sidecar round-trip preserves every field exactly.
    let bytes = postcard::to_allocvec(&sidecar).expect("encode sidecar");
    let decoded: WasmPluginManifest = postcard::from_bytes(&bytes).expect("decode sidecar");
    assert_eq!(decoded, sidecar);

    std::fs::write(ws.0.path().join("signed.wasm.postcard"), &bytes).expect("write sidecar");

    // Inline override of `limits` on a signed sidecar must be rejected.
    std::fs::write(ws.0.path().join("cordis.yml"), "- id: s1\n  name: ./signed.wasm\n  limits:\n    max_memory_bytes: 4194304\n").expect("write yml");
    let (fs, _mount) = ws.fs();
    let err = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new())
      .await
      .err()
      .expect("must reject inline limits override of signed sidecar");
    assert!(matches!(err, IncludeError::Host(ref h) if h.code == "INVALID_WASM_MANIFEST" && h.message.contains("signed sidecar")), "got: {err:?}");

    // Inline `blake3` filling `None` on a signed sidecar is permitted and loads cleanly.
    let digest = cordis_integrity::blake3_hash(&wasm_bytes).to_hex();
    std::fs::write(ws.0.path().join("cordis.yml"), format!("- id: s1\n  name: ./signed.wasm\n  blake3: {digest}\n")).expect("write yml");
    let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Minimal).expect("loader").with_signature_verifier(Arc::new(|_, _, _| Ok(()))).with_module_root(ws.0.path());
    let (fs, _mount) = ws.fs();
    let inc = Include::start_with_wasm_loader(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new(), loader)
      .await
      .expect("inline blake3 fill on signed sidecar should succeed");
    inc.settle().await.expect("settle");
    inc.dispose().await.expect("dispose");
  }

  #[tokio::test]
  async fn declarative_manifest_preserves_allowed_provides_and_max_provided_services_and_rejects_signed_conflicts() {
    use std::collections::BTreeMap;

    use cordis_cli::WorkerConfig;
    use cordis_cli::runtime::include::decl_wasm_manifest_schema;
    use cordis_cli::runtime::worker::{NativeRuntime, build_logger};
    use cordis_spec::SchemaType;

    // 1. Schema exposes allowed_provides/allowedProvides and max_provided_services/maxProvidedServices.
    let SchemaType::Object { fields, .. } = decl_wasm_manifest_schema() else {
      panic!("expected object schema");
    };
    assert!(fields.contains_key("allowed_provides"));
    assert!(fields.contains_key("allowedProvides"));
    assert!(fields.contains_key("max_provided_services"));
    assert!(fields.contains_key("maxProvidedServices"));
    let SchemaType::Optional { inner } = &fields["limits"].schema else {
      panic!("expected optional limits schema");
    };
    let SchemaType::Object { fields: lim_fields, .. } = inner.as_ref() else {
      panic!("expected limits object schema");
    };
    assert!(lim_fields.contains_key("max_provided_services"));
    assert!(lim_fields.contains_key("maxProvidedServices"));

    // 2. Declarative ConfigValue parsing preserves allowed_provides & max_provided_services (snake_case & camelCase).
    let decl_snake = obj([
      ("id", ConfigValue::String("prov-snake".into())),
      ("name", ConfigValue::String("./prov.wasm".into())),
      ("allowed_provides", ConfigValue::Array(vec![ConfigValue::String("custom:cache".into()), ConfigValue::String("custom:metrics".into())])),
      ("limits", obj([("max_provided_services", ConfigValue::Int(4))])),
    ]);
    let m_snake = parse_decl_wasm_manifest(&decl_snake).expect("parse snake_case allowed_provides & limits.max_provided_services");
    assert!(m_snake.allowed_provides.contains("custom:cache"));
    assert!(m_snake.allowed_provides.contains("custom:metrics"));
    assert_eq!(m_snake.limits.as_ref().and_then(|l| l.max_provided_services), Some(4));

    let decl_camel = obj([
      ("id", ConfigValue::String("prov-camel".into())),
      ("name", ConfigValue::String("./prov.wasm".into())),
      ("allowedProvides", ConfigValue::String("custom:auth".into())),
      ("limits", obj([("maxProvidedServices", ConfigValue::Int(2))])),
    ]);
    let m_camel = parse_decl_wasm_manifest(&decl_camel).expect("parse camelCase allowedProvides & limits.maxProvidedServices");
    assert!(m_camel.allowed_provides.contains("custom:auth"));
    assert_eq!(m_camel.limits.as_ref().and_then(|l| l.max_provided_services), Some(2));

    let decl_top = obj([("id", ConfigValue::String("prov-top".into())), ("name", ConfigValue::String("./prov.wasm".into())), ("maxProvidedServices", ConfigValue::Int(3))]);
    let m_top = parse_decl_wasm_manifest(&decl_top).expect("parse top-level maxProvidedServices");
    assert_eq!(m_top.limits.as_ref().and_then(|l| l.max_provided_services), Some(3));

    // 3. Conflicting inline allowed_provides and max_provided_services against signed sidecar are rejected.
    let ws = TempDir::new("signed-provides");
    std::fs::write(ws.0.path().join("signed.wasm"), minimal_component_wasm()).expect("write wasm");
    let mut sidecar = WasmPluginManifest::new("signed-prov")
      .with_limits(WasmManifestLimits { max_provided_services: Some(2), ..WasmManifestLimits::default() })
      .with_signature(WasmManifestSignature { algorithm: "ed25519".into(), public_key: vec![0x11; 32], signature: vec![0x22; 64] });
    sidecar.allowed_provides.insert("custom:safe".into());
    std::fs::write(ws.0.path().join("signed.wasm.postcard"), postcard::to_allocvec(&sidecar).unwrap()).expect("write sidecar");

    for bad_yml in [
      "- id: s1\n  name: ./signed.wasm\n  allowed_provides:\n    - custom:evil\n", "- id: s1\n  name: ./signed.wasm\n  limits:\n    max_provided_services: 9\n",
      "- id: s1\n  name: ./signed.wasm\n  max_provided_services: 9\n",
    ] {
      std::fs::write(ws.0.path().join("cordis.yml"), bad_yml).expect("write yml");
      let (fs, _mount) = ws.fs();
      let err = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new())
        .await
        .err()
        .expect("must reject conflicting inline override against signed sidecar");
      assert!(matches!(err, IncludeError::Host(ref h) if h.code == "INVALID_WASM_MANIFEST" && h.message.contains("signed sidecar")), "for yml:\n{bad_yml}\ngot: {err:?}");
    }

    // 4. Declarative YAML and CLI --wasm-manifest both preserve allowed_provides and max_provided_services.
    let cli_ws = TempDir::new("cli-manifest-provides");
    std::fs::write(cli_ws.0.path().join("plugin.wasm"), minimal_component_wasm()).expect("write wasm");
    let cfg_path = cli_ws.0.path().join("cordis.yml");
    std::fs::write(&cfg_path, "[]\n").expect("write empty cordis.yml");

    let mut cli_manifest = WasmPluginManifest::new("cli-prov").with_limits(WasmManifestLimits { max_provided_services: Some(5), ..WasmManifestLimits::default() });
    cli_manifest.allowed_provides.insert("custom:svc".into());
    let manifest_path = cli_ws.0.path().join("plugin.manifest.json");
    std::fs::write(&manifest_path, serde_json::to_vec(&cli_manifest).unwrap()).expect("write json manifest");

    let mut wcfg = WorkerConfig {
      base_url: Some(cli_ws.0.path().to_string_lossy().into_owned()),
      path: cfg_path.to_string_lossy().into_owned(),
      wasm_plugins: vec!["./plugin.wasm".into()],
      wasm_manifests: vec![manifest_path.to_string_lossy().into_owned()],
      allow_unsigned_wasm: true,
      ..WorkerConfig::default()
    };
    wcfg.env.no_env = true;
    let logger_svc = build_logger(&wcfg).expect("build_logger");
    let penv = BTreeMap::new();
    let rt = NativeRuntime::boot_with_env(&wcfg, &logger_svc.logger("cordis"), Some(&penv)).await.expect("boot with --wasm-manifest");
    let active = rt.include().wasm_plugins().all();
    assert_eq!(active.len(), 1);
    assert!(active[0].manifest.allowed_provides.contains("custom:svc"), "CLI --wasm-manifest must preserve allowed_provides");
    assert_eq!(active[0].manifest.limits.as_ref().and_then(|l| l.max_provided_services), Some(5), "CLI --wasm-manifest must preserve max_provided_services");
    rt.shutdown().await;
  }

  #[tokio::test]
  async fn unverified_sidecar_cannot_escalate_capabilities_or_profile_while_verified_sidecar_succeeds() {
    use std::collections::BTreeMap;

    use cordis_cli::runtime::config::WorkerConfig;
    use cordis_cli::runtime::worker::{NativeRuntime, build_logger};
    use cordis_package_wasm::{WasmResourceLimits, WasmResourceProfile, sign_manifest_ml_dsa_65_signature};

    let ws = TempDir::new("sidecar-trust-boundary");
    let wasm_bytes = minimal_component_wasm();
    let wasm_path = ws.0.path().join("plug.wasm");
    std::fs::write(&wasm_path, &wasm_bytes).expect("write wasm");
    let cfg_path = ws.0.path().join("cordis.yml");
    std::fs::write(&cfg_path, "- id: plug\n  name: ./plug.wasm\n").expect("write cordis.yml");
    let sidecar_path = ws.0.path().join("plug.wasm.postcard");

    let mk_cfg = |allow_unsigned: bool| {
      let mut cfg =
        WorkerConfig { base_url: Some(ws.0.path().to_string_lossy().into_owned()), path: cfg_path.to_string_lossy().into_owned(), allow_unsigned_wasm: allow_unsigned, ..WorkerConfig::default() };
      cfg.env.no_env = true;
      cfg
    };
    let penv = BTreeMap::new();

    // 1. Unsigned sidecar requesting privileged capabilities and Polyglot profile MUST NOT escalate host ceilings.
    let mut unsigned_cap = WasmPluginManifest::new("plug");
    unsigned_cap.profile = Some(WasmResourceProfile::Polyglot);
    unsigned_cap.allowed_events.insert("escalated:event".into());
    unsigned_cap.allowed_outbound_hosts.insert("evil.example.com".into());
    unsigned_cap.inject.insert("std:http".into());
    std::fs::write(&sidecar_path, postcard::to_allocvec(&unsigned_cap).unwrap()).expect("write unsigned sidecar");

    let wcfg_unsigned = mk_cfg(true);
    let logger_svc = build_logger(&wcfg_unsigned).expect("build_logger");
    let rt_unsigned = NativeRuntime::boot_with_env(&wcfg_unsigned, &logger_svc.logger("cordis"), Some(&penv)).await.expect("unsigned sidecar should boot clamped to host ceiling");
    let unsigned_caps = rt_unsigned.wasm_loader().capabilities();
    assert!(!unsigned_caps.allowed_events().contains("escalated:event"), "unsigned sidecar must not escalate allowed_events ceiling");
    assert!(!unsigned_caps.allowed_inject().contains("std:http"), "unsigned sidecar must not escalate allowed_inject ceiling");
    assert!(unsigned_caps.allowed_outbound_hosts().is_empty(), "unsigned sidecar must not escalate allowed_outbound_hosts ceiling");
    assert_eq!(
      rt_unsigned.wasm_loader().limits().max_memory_bytes,
      WasmResourceLimits::from_profile(WasmResourceProfile::Minimal).max_memory_bytes,
      "unverified sidecar must not raise worker resource profile above Minimal"
    );
    rt_unsigned.shutdown().await;

    // 2. Sidecar signed by an UNTRUSTED key MUST NOT escalate capabilities or profile (and fails in strict mode).
    let trusted_kp = cordis_integrity::MlDsa65Keypair::generate().unwrap();
    let untrusted_kp = cordis_integrity::MlDsa65Keypair::generate().unwrap();
    let mut untrusted_signed = unsigned_cap.clone();
    untrusted_signed.signature = Some(sign_manifest_ml_dsa_65_signature(untrusted_kp.secret_key(), &wasm_bytes, &untrusted_signed).unwrap());
    std::fs::write(&sidecar_path, postcard::to_allocvec(&untrusted_signed).unwrap()).expect("write untrusted signed sidecar");

    let wcfg_strict = mk_cfg(false);
    let err_untrusted = match NativeRuntime::boot_with_env_and_trust_keys(&wcfg_strict, &logger_svc.logger("cordis"), Some(&penv), &[trusted_kp.public_key().clone()]).await {
      Ok(_) => panic!("sidecar signed by untrusted key must be rejected in strict mode"),
      Err(e) => e,
    };
    assert!(!err_untrusted.to_string().is_empty());

    // 3. Sidecar signed by a TRUSTED key in extra_trust_keys passes verification, raises profile, and grants declared capabilities.
    let mut trusted_signed = unsigned_cap;
    trusted_signed.signature = Some(sign_manifest_ml_dsa_65_signature(trusted_kp.secret_key(), &wasm_bytes, &trusted_signed).unwrap());
    std::fs::write(&sidecar_path, postcard::to_allocvec(&trusted_signed).unwrap()).expect("write trusted signed sidecar");

    let rt_trusted = NativeRuntime::boot_with_env_and_trust_keys(&wcfg_strict, &logger_svc.logger("cordis"), Some(&penv), &[trusted_kp.public_key().clone()])
      .await
      .expect("sidecar verified against trusted key should boot with declared profile and capabilities");
    let trusted_policy = rt_trusted.wasm_loader().capability_ceiling();
    assert!(trusted_policy.is_per_plugin());
    assert!(!rt_trusted.wasm_loader().capabilities().allowed_events().contains("escalated:event"), "verified sidecar must not escalate default ceiling for other plugins");
    let trusted_caps = trusted_policy.ceiling_for_plugin("plug");
    assert!(trusted_caps.allowed_events().contains("escalated:event"), "verified signed sidecar should grant declared allowed_events");
    assert!(trusted_caps.allowed_inject().contains("std:http"), "verified signed sidecar should grant declared inject");
    assert!(!trusted_caps.allowed_outbound_hosts().is_empty(), "verified signed sidecar should grant declared allowed_outbound_hosts");
    assert_eq!(
      rt_trusted.wasm_loader().limits().max_memory_bytes,
      WasmResourceLimits::from_profile(WasmResourceProfile::Polyglot).max_memory_bytes,
      "verified signed sidecar should raise worker resource profile to Polyglot"
    );
    let active = rt_trusted.include().wasm_plugins().all();
    assert_eq!(active.len(), 1);
    assert!(active[0].manifest.allowed_events.contains("escalated:event"));
    rt_trusted.shutdown().await;
  }

  #[cfg(unix)]
  #[tokio::test]
  async fn confined_sidecar_loader_rejects_symlinks_and_canonicalization_failures() {
    use cordis_cli::runtime::config::load_confined_sidecar_manifest;

    let ws = TempDir::new("sidecar-symlink-reject");
    let outside = TempDir::new("sidecar-symlink-outside");
    let wasm_path = ws.0.path().join("plug.wasm");
    std::fs::write(&wasm_path, minimal_component_wasm()).expect("write wasm");
    std::fs::write(ws.0.path().join("cordis.yml"), "- id: plug\n  name: ./plug.wasm\n").expect("write cordis.yml");

    let outside_sidecar = outside.0.path().join("outside.postcard");
    let m = WasmPluginManifest::new("escaped");
    std::fs::write(&outside_sidecar, postcard::to_allocvec(&m).unwrap()).expect("write outside sidecar");

    let symlink_sidecar = ws.0.path().join("plug.wasm.postcard");
    std::os::unix::fs::symlink(&outside_sidecar, &symlink_sidecar).expect("create symlinked sidecar");

    // 1. Direct unified loader rejects symlinked sidecar with explicit base_dir.
    let err_with_base = load_confined_sidecar_manifest(&wasm_path, Some(ws.0.path())).expect_err("symlinked sidecar with base_dir must be rejected");
    assert!(err_with_base.contains("symlink"), "expected symlink rejection, got: {err_with_base}");

    // 2. Direct unified loader rejects symlinked sidecar even when base_dir is None.
    let err_no_base = load_confined_sidecar_manifest(&wasm_path, None).expect_err("symlinked sidecar without base_dir must be rejected");
    assert!(err_no_base.contains("symlink"), "expected symlink rejection, got: {err_no_base}");

    // 3. Nonexistent/uncanonicalizable base_dir fails closed (never falls back to unconfined load).
    let missing_base = ws.0.path().join("does-not-exist");
    let err_missing = load_confined_sidecar_manifest(&wasm_path, Some(&missing_base)).expect_err("uncanonicalizable base_dir must fail closed");
    assert!(err_missing.contains("canonicalize"), "expected canonicalization failure, got: {err_missing}");

    // 4. Include::start rejects the symlinked sidecar fail-closed.
    let (fs, _mount) = ws.fs();
    let err_inc =
      Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().expect("Include::start must reject symlinked sidecar");
    assert!(matches!(err_inc, IncludeError::Host(ref h) if h.code == "INVALID_WASM_MANIFEST" && h.message.contains("symlink")), "got: {err_inc:?}");
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn native_runtime_enforces_per_plugin_wasm_capability_ceilings_without_cross_plugin_leakage() {
    use std::collections::BTreeMap;

    use cordis_cli::WorkerConfig;
    use cordis_cli::runtime::worker::{NativeRuntime, build_logger};
    use cordis_package_wasm::{KvGetRequest, WasmRpcService, encode_postcard, sign_manifest_ml_dsa_65_signature};

    // Real WASM component whose `on-call` dispatches by method name:
    //   "emit_alpha"    -> host::emit("alpha:evt", b"hi")
    //   "kv_get"        -> host::call("std:kv", "get", payload)
    //   "provide_alpha" -> host::provide("svc_a")
    let build_probe_wasm = |probe_svc: &str| -> Vec<u8> {
      let probe_hex = crate::common::wasm_helpers::escape_wat_bytes(probe_svc.as_bytes());
      let probe_len = probe_svc.len();
      let wat = format!(
        r#"
(component
  (import "cordis:plugin/host@1.0.0" (instance $host
    (export "emit" (func $emit (param "topic" string) (param "payload" (list u8)) (result (result u32 (error string)))))
    (export "provide" (func $provide (param "service" string) (result (result (error string)))))
    (export "call" (func $call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
  ))
  (core module $mem_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get 2) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get 3)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $mem))
  (alias core export $mem_inst "realloc" (core func $realloc))
  (alias export $host "emit" (func $host_emit))
  (alias export $host "provide" (func $host_provide))
  (alias export $host "call" (func $host_call))
  (core func $host_emit_lower (canon lower (func $host_emit) (memory $mem) (realloc $realloc)))
  (core func $host_provide_lower (canon lower (func $host_provide) (memory $mem) (realloc $realloc)))
  (core func $host_call_lower (canon lower (func $host_call) (memory $mem) (realloc $realloc)))
  (core module $impl_mod
    (import "env" "memory" (memory 1))
    (import "host" "emit" (func $emit (param i32 i32 i32 i32 i32)))
    (import "host" "provide" (func $provide (param i32 i32 i32)))
    (import "host" "call" (func $call (param i32 i32 i32 i32 i32 i32 i32)))
    (data (i32.const 512) "alpha:evt")
    (data (i32.const 528) "hi")
    (data (i32.const 544) "kv")
    (data (i32.const 560) "get")
    (data (i32.const 576) "svc_a")
    (data (i32.const 592) "ok")
    (data (i32.const 608) "{probe_hex}")
    (func (export "apply") (param i32 i32) (result i32)
      (call $provide (i32.const 608) (i32.const {probe_len}) (i32.const 256))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-call") (param $s_ptr i32) (param $s_len i32) (param $m_ptr i32) (param $m_len i32) (param $p_ptr i32) (param $p_len i32) (result i32)
      (local $tag i32)
      (local.set $tag (i32.load8_u (local.get $m_ptr)))
      ;; 'e' (101) -> emit_alpha
      (if (i32.eq (local.get $tag) (i32.const 101))
        (then
          (call $emit (i32.const 512) (i32.const 9) (i32.const 528) (i32.const 2) (i32.const 128))
          (if (i32.eq (i32.load8_u (i32.const 128)) (i32.const 0))
            (then
              (i32.store (i32.const 256) (i32.const 0))
              (i32.store (i32.const 260) (i32.const 592))
              (i32.store (i32.const 264) (i32.const 2))
            )
            (else
              (i32.store (i32.const 256) (i32.const 1))
              (i32.store (i32.const 260) (i32.load (i32.const 132)))
              (i32.store (i32.const 264) (i32.load (i32.const 136)))
            )
          )
          (return (i32.const 256))
        )
      )
      ;; 'k' (107) -> kv_get
      (if (i32.eq (local.get $tag) (i32.const 107))
        (then
          (call $call (i32.const 544) (i32.const 2) (i32.const 560) (i32.const 3) (local.get $p_ptr) (local.get $p_len) (i32.const 256))
          (return (i32.const 256))
        )
      )
      ;; 'p' (112) -> provide_alpha
      (call $provide (i32.const 576) (i32.const 5) (i32.const 128))
      (if (i32.eq (i32.load8_u (i32.const 128)) (i32.const 0))
        (then
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (i32.const 592))
          (i32.store (i32.const 264) (i32.const 2))
        )
        (else
          (i32.store (i32.const 256) (i32.const 1))
          (i32.store (i32.const 260) (i32.load (i32.const 132)))
          (i32.store (i32.const 264) (i32.load (i32.const 136)))
        )
      )
      (i32.const 256)
    )
    (func (export "dispose"))
  )
  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance (export "memory" (memory $mem))))
    (with "host" (instance
      (export "emit" (func $host_emit_lower))
      (export "provide" (func $host_provide_lower))
      (export "call" (func $host_call_lower))
    ))
  ))
  (func $apply (param "config" (list u8)) (result (result (error string))) (canon lift (core func $impl_inst "apply") (memory $mem) (realloc $realloc)))
  (func $on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $impl_inst "on-event") (memory $mem) (realloc $realloc)))
  (func $on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $impl_inst "on-call") (memory $mem) (realloc $realloc)))
  (func $dispose (canon lift (core func $impl_inst "dispose") (memory $mem) (realloc $realloc)))
  (instance $g
    (export "apply" (func $apply))
    (export "on-event" (func $on_event))
    (export "on-call" (func $on_call))
    (export "dispose" (func $dispose))
  )
  (export "cordis:plugin/guest@1.0.0" (instance $g))
)
"#
      );
      wat::parse_str(&wat).expect("valid multi-plugin isolation component WAT")
    };
    let wasm_a = build_probe_wasm("probe_a");
    let wasm_b = build_probe_wasm("probe_b");

    // 1. Declarative isolation: Plugin A's allowed_inject / allowed_events / allowed_provides MUST NOT leak to Plugin B.
    let ws = TempDir::new("per-plugin-isolation");
    let dir = ws.0.path();
    std::fs::write(dir.join("plug_a.wasm"), &wasm_a).unwrap();
    std::fs::write(dir.join("plug_b.wasm"), &wasm_b).unwrap();

    // Unsigned sidecar on plug_b trying to escalate into plug_a's capabilities.
    let mut b_sidecar = WasmPluginManifest::new("plugin-b");
    b_sidecar.inject.insert("kv".into());
    b_sidecar.allowed_kv_stores.insert("alpha_kv".into());
    b_sidecar.allowed_events.insert("alpha:evt".into());
    b_sidecar.allowed_provides.insert("svc_a".into());
    b_sidecar.allowed_provides.insert("probe_b".into());
    std::fs::write(dir.join("plug_b.wasm.postcard"), postcard::to_allocvec(&b_sidecar).unwrap()).unwrap();

    let cfg_path = dir.join("cordis.yml");
    std::fs::write(
      &cfg_path,
      r#"- id: plugin-a
  name: ./plug_a.wasm
  inject: ["kv"]
  allowed_kv_stores: [alpha_kv]
  allowed_events: ["alpha:evt"]
  allowed_provides: [svc_a, probe_a]
- id: plugin-b
  name: ./plug_b.wasm
  allowed_events: ["beta:evt"]
  allowed_provides: [probe_b]
"#,
    )
    .unwrap();

    let mut cfg = WorkerConfig { base_url: Some(dir.to_string_lossy().into_owned()), path: cfg_path.to_string_lossy().into_owned(), allow_unsigned_wasm: true, ..WorkerConfig::default() };
    cfg.env.no_env = true;
    let logger_svc = build_logger(&cfg).expect("logger");
    let rt = NativeRuntime::boot_with_env(&cfg, &logger_svc.logger("cordis"), Some(&BTreeMap::new())).await.expect("boot multi-plugin NativeRuntime");

    let policy = rt.wasm_loader().capability_ceiling();
    assert!(policy.is_per_plugin(), "NativeRuntime must use PerPlugin capability ceiling policy");
    let ceil_a = policy.ceiling_for_plugin("plugin-a");
    let ceil_b = policy.ceiling_for_plugin("plugin-b");
    assert!(ceil_a.allowed_inject().contains("kv"));
    assert!(ceil_a.allowed_events().contains("alpha:evt"));
    assert!(ceil_a.allowed_provides().contains("svc_a"));
    assert!(!ceil_b.allowed_inject().contains("kv"), "plugin-a inject must not leak to plugin-b ceiling");
    assert!(!ceil_b.allowed_events().contains("alpha:evt"), "plugin-a allowed_events must not leak to plugin-b ceiling");
    assert!(!ceil_b.allowed_provides().contains("svc_a"), "plugin-a allowed_provides must not leak to plugin-b ceiling");

    let probe_a = rt.ctx().service_named::<WasmRpcService>("probe_a").expect("probe_a service");
    let probe_b = rt.ctx().service_named::<WasmRpcService>("probe_b").expect("probe_b service");
    let kv_payload = encode_postcard(&KvGetRequest { store: "alpha_kv".into(), key: "k".into() }).unwrap();

    // Plugin A succeeds on its declared capabilities.
    assert_eq!(probe_a.call("emit_alpha", Vec::new()).await.expect("plugin-a emit alpha:evt"), b"ok");
    probe_a.call("kv_get", kv_payload.clone()).await.expect("plugin-a std:kv get on alpha_kv");
    assert_eq!(probe_a.call("provide_alpha", Vec::new()).await.expect("plugin-a provide svc_a"), b"ok");

    // Plugin B is denied all of Plugin A's capabilities even though both run in the same NativeRuntime.
    assert!(probe_b.call("emit_alpha", Vec::new()).await.is_err(), "plugin-b must NOT be allowed to emit plugin-a's event");
    assert!(probe_b.call("kv_get", kv_payload).await.is_err(), "plugin-b must NOT be allowed to call plugin-a's injected std:kv");
    assert!(probe_b.call("provide_alpha", Vec::new()).await.is_err(), "plugin-b must NOT be allowed to provide plugin-a's service");

    rt.shutdown().await;

    // 2. Signed sidecar isolation: verified signed capabilities for plugin-a do NOT leak to plugin-b.
    let ws_signed = TempDir::new("per-plugin-signed-isolation");
    let sdir = ws_signed.0.path();
    std::fs::write(sdir.join("signed_a.wasm"), &wasm_a).unwrap();
    std::fs::write(sdir.join("signed_b.wasm"), &wasm_b).unwrap();

    let kp = cordis_integrity::MlDsa65Keypair::generate().unwrap();
    let mut m_a = WasmPluginManifest::new("signed-a");
    m_a.allowed_events.insert("alpha:evt".into());
    m_a.allowed_provides.insert("svc_a".into());
    m_a.allowed_provides.insert("probe_a".into());
    m_a.signature = Some(sign_manifest_ml_dsa_65_signature(kp.secret_key(), &wasm_a, &m_a).unwrap());
    std::fs::write(sdir.join("signed_a.wasm.postcard"), postcard::to_allocvec(&m_a).unwrap()).unwrap();

    let mut m_b = WasmPluginManifest::new("signed-b");
    m_b.allowed_events.insert("beta:evt".into());
    m_b.allowed_provides.insert("probe_b".into());
    m_b.signature = Some(sign_manifest_ml_dsa_65_signature(kp.secret_key(), &wasm_b, &m_b).unwrap());
    std::fs::write(sdir.join("signed_b.wasm.postcard"), postcard::to_allocvec(&m_b).unwrap()).unwrap();

    let scfg_path = sdir.join("cordis.yml");
    std::fs::write(&scfg_path, "- id: signed-a\n  name: ./signed_a.wasm\n- id: signed-b\n  name: ./signed_b.wasm\n").unwrap();
    let mut scfg = WorkerConfig { base_url: Some(sdir.to_string_lossy().into_owned()), path: scfg_path.to_string_lossy().into_owned(), allow_unsigned_wasm: false, ..WorkerConfig::default() };
    scfg.env.no_env = true;
    let rt_s =
      NativeRuntime::boot_with_env_and_trust_keys(&scfg, &logger_svc.logger("cordis"), Some(&BTreeMap::new()), &[kp.public_key().clone()]).await.expect("boot signed multi-plugin NativeRuntime");

    let sp_a = rt_s.ctx().service_named::<WasmRpcService>("probe_a").expect("signed probe_a");
    let sp_b = rt_s.ctx().service_named::<WasmRpcService>("probe_b").expect("signed probe_b");
    assert_eq!(sp_a.call("emit_alpha", Vec::new()).await.expect("signed-a emit alpha:evt"), b"ok");
    assert_eq!(sp_a.call("provide_alpha", Vec::new()).await.expect("signed-a provide svc_a"), b"ok");
    assert!(sp_b.call("emit_alpha", Vec::new()).await.is_err(), "signed-a allowed_events must not leak to signed-b");
    assert!(sp_b.call("provide_alpha", Vec::new()).await.is_err(), "signed-a allowed_provides must not leak to signed-b");

    rt_s.shutdown().await;
  }
}
