#![cfg(feature = "runtime")]

use cordis_cli::include::decl_wasm_manifest_schema;
use cordis_spec::SchemaType;

#[test]
fn decl_wasm_manifest_schema_is_object() {
    assert!(matches!(
        decl_wasm_manifest_schema(),
        SchemaType::Object { .. }
    ));
}

#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
mod wasm_host_tests {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use cordis_cli::include::{
        ComponentMap, ConfigValue, Include, IncludeConfig, IncludeError,
        lower_config_value_to_entries, parse_decl_wasm_manifest, validate_decl_wasm_config,
    };
    use cordis_core::Context;
    use cordis_fs::{Fs, FsProvider, LocalFs, MountGuard};
    use cordis_package_wasm::{
        WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema, WasmManifestLimits,
        WasmManifestSignature, WasmPluginLoader, WasmPluginManifest, WasmResourceProfile,
        WasmTrustPolicy, WasmWasiPolicy, WasmWasiStdioMode,
    };
    use url::Url;

    static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

    struct TempDir {
        dir: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "cordis-include-wasm-{prefix}-{}-{id}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            Self { dir }
        }
        fn fs(&self) -> (Fs, MountGuard) {
            let url = Url::from_directory_path(&self.dir).expect("dir url");
            let fs = Fs::with_base_url(url).expect("fs with base");
            let guard = fs
                .mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>)
                .expect("mount local fs");
            (fs, guard)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn minimal_component_wasm() -> Vec<u8> {
        let wat = r#"
(component
  (type $header' (record (field "name" string) (field "value" string)))
  (export $header "header" (type $header'))
  (type $key-value' (record (field "key" string) (field "value" string)))
  (export $key-value "key-value" (type $key-value'))
  (type $config-field' (record (field "key" string) (field "node" u32)))
  (export $config-field "config-field" (type $config-field'))
  (type $config-value' (variant
    (case "null-val")
    (case "bool-val" bool)
    (case "int-val" s64)
    (case "float-val" f64)
    (case "string-val" string)
    (case "array-val" (list u32))
    (case "object-val" (list $config-field))
  ))
  (export $config-value "config-value" (type $config-value'))
  (type $config-entry' (record (field "key" string) (field "value" $config-value) (field "nodes" (list $config-value))))
  (export $config-entry "config-entry" (type $config-entry'))
  (type $http-request-envelope' (record
    (field "method" string)
    (field "url" string)
    (field "path" string)
    (field "query" (list $key-value))
    (field "headers" (list $header))
    (field "params" (list $key-value))
    (field "body" (list u8))
  ))
  (export $http-request-envelope "http-request-envelope" (type $http-request-envelope'))
  (type $http-response-envelope' (record
    (field "status" u16)
    (field "status-text" string)
    (field "headers" (list $header))
    (field "body" (list u8))
  ))
  (export $http-response-envelope "http-response-envelope" (type $http-response-envelope'))
  (type $watch-event-kind' (enum "create" "modify" "remove" "any" "create-dir" "remove-dir"))
  (export $watch-event-kind "watch-event-kind" (type $watch-event-kind'))
  (type $watch-event' (record (field "path" string) (field "kind" $watch-event-kind)))
  (export $watch-event "watch-event" (type $watch-event'))
  (type $page-info' (record (field "path" string) (field "title" string)))
  (export $page-info "page-info" (type $page-info'))
  (type $meta-element' (record (field "name" string) (field "content" string)))
  (export $meta-element "meta-element" (type $meta-element'))
  (type $link-element' (record (field "rel" string) (field "href" string)))
  (export $link-element "link-element" (type $link-element'))
  (type $head-element' (variant
    (case "meta" $meta-element)
    (case "link" $link-element)
    (case "style" string)
  ))
  (export $head-element "head-element" (type $head-element'))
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
    (func (export "init") (param i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 1))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-http-request") (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store16 (i32.const 260) (i32.const 200))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.store (i32.const 268) (i32.const 0))
      (i32.store (i32.const 272) (i32.const 0))
      (i32.store (i32.const 276) (i32.const 0))
      (i32.store (i32.const 280) (i32.const 0))
      (i32.store (i32.const 284) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-fs-watch") (param i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-ssr-head") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-ssr-slot") (param i32 i32 i32 i32 i32 i32) (result i32)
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
  (core instance $i (instantiate $m))
  (alias core export $i "memory" (core memory $mem))
  (alias core export $i "realloc" (core func $realloc))
  (func $init (param "config" (list $config-entry)) (result (result (list u8) (error string)))
    (canon lift (core func $i "init") (memory $mem) (realloc $realloc)))
  (func $on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $i "on-event") (memory $mem) (realloc $realloc)))
  (func $on_http_request (param "event-name" string) (param "request" $http-request-envelope) (result (result $http-response-envelope (error string)))
    (canon lift (core func $i "on-http-request") (memory $mem) (realloc $realloc)))
  (func $on_fs_watch (param "event-name" string) (param "event" $watch-event) (result (result (error string)))
    (canon lift (core func $i "on-fs-watch") (memory $mem) (realloc $realloc)))
  (func $on_ssr_head (param "event-name" string) (param "page" $page-info) (result (result (list $head-element) (error string)))
    (canon lift (core func $i "on-ssr-head") (memory $mem) (realloc $realloc)))
  (func $on_ssr_slot (param "event-name" string) (param "slot-name" string) (param "props" (list $config-entry)) (result (result string (error string)))
    (canon lift (core func $i "on-ssr-slot") (memory $mem) (realloc $realloc)))
  (func $dispose (result (result (error string)))
    (canon lift (core func $i "dispose") (memory $mem) (realloc $realloc)))
  (instance $lc
    (export "init" (func $init))
    (export "on-event" (func $on_event))
    (export "on-http-request" (func $on_http_request))
    (export "on-fs-watch" (func $on_fs_watch))
    (export "on-ssr-head" (func $on_ssr_head))
    (export "on-ssr-slot" (func $on_ssr_slot))
    (export "dispose" (func $dispose))
  )
  (export "cordis:plugin/lifecycle@0.2.0" (instance $lc))
)
"#;
        wat::parse_str(wat).expect("valid minimal component WAT")
    }

    fn obj(entries: impl IntoIterator<Item = (&'static str, ConfigValue)>) -> ConfigValue {
        ConfigValue::object(
            entries
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v))
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn parses_manifest_and_validates_config_schema() {
        let decl = obj([
            ("id", ConfigValue::String("w1".into())),
            ("name", ConfigValue::String("./p.wasm".into())),
            (
                "inject",
                ConfigValue::Array(vec![ConfigValue::String("logger".into())]),
            ),
            ("events", ConfigValue::String("app/ping".into())),
            (
                "config_schema",
                obj([
                    ("strict", ConfigValue::Bool(true)),
                    (
                        "fields",
                        obj([(
                            "token",
                            obj([
                                ("type", ConfigValue::String("string".into())),
                                ("required", ConfigValue::Bool(true)),
                            ]),
                        )]),
                    ),
                ]),
            ),
        ]);
        let manifest = parse_decl_wasm_manifest(&decl).expect("valid manifest");
        assert!(manifest.inject.contains("logger"));
        assert!(manifest.allowed_events.contains("app/ping"));
        let schema = manifest.config_schema.as_ref().expect("schema");

        let ok_cfg = obj([("token", ConfigValue::String("abc".into()))]);
        validate_decl_wasm_config("./p.wasm", Some(&ok_cfg), schema).expect("valid config");
        assert_eq!(
            lower_config_value_to_entries(&ok_cfg).expect("lower").len(),
            1
        );

        let bad_cfg = obj([("token", ConfigValue::Int(123))]);
        assert!(validate_decl_wasm_config("./p.wasm", Some(&bad_cfg), schema).is_err());
    }

    #[tokio::test]
    async fn loads_executes_and_unloads_real_wasm_plugin_with_ledger() {
        let ws = TempDir::new("exec");
        std::fs::write(ws.dir.join("plugin.wasm"), minimal_component_wasm()).expect("write wasm");
        std::fs::write(
            ws.dir.join("cordis.yml"),
            "- id: w1\n  name: ./plugin.wasm\n  config:\n    greeting: hi\n",
        )
        .expect("write yml");

        let ctx = Context::new();
        let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Minimal)
            .expect("loader")
            .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
            .with_module_root(ws.dir.clone());
        let (fs, _mount) = ws.fs();
        let inc = Include::start_with_wasm_loader(
            ctx,
            fs,
            IncludeConfig {
                path: "cordis.yml".into(),
                ..Default::default()
            },
            ComponentMap::new(),
            loader,
            None,
        )
        .await
        .expect("start with wasm");
        inc.settle().await.expect("settle wasm");

        let table = inc.wasm_plugins();
        assert_eq!(table.all().len(), 1);
        assert!(table.get(&ws.dir.join("plugin.wasm")).is_some());
        table.verify_ledger().expect("wasm ledger valid");

        inc.dispose().await.expect("dispose");
        assert!(table.all().is_empty());
        table
            .verify_ledger()
            .expect("wasm ledger valid after unload");
    }

    #[tokio::test]
    async fn rejects_wasm_path_traversal_absolute_file_url_and_symlink_escape() {
        let ws = TempDir::new("confine");
        let outside = TempDir::new("outside");
        let outside_wasm = outside.dir.join("escape.wasm");
        std::fs::write(&outside_wasm, minimal_component_wasm()).expect("write outside wasm");

        for bad_spec in [
            "../outside/escape.wasm",
            outside_wasm.to_string_lossy().as_ref(),
            &format!("file://{}", outside_wasm.display()),
        ] {
            std::fs::write(
                ws.dir.join("cordis.yml"),
                format!("- id: bad\n  name: {bad_spec:?}\n"),
            )
            .expect("write yml");
            let (fs, _mount) = ws.fs();
            let err = Include::start(
                Context::new(),
                fs,
                IncludeConfig {
                    path: "cordis.yml".into(),
                    ..Default::default()
                },
                ComponentMap::new(),
            )
            .await
            .err()
            .expect("must reject escaped wasm path");
            assert!(
                matches!(err, IncludeError::Host(ref h) if h.code == "WASM_PATH_OUTSIDE_BASE_DIR"),
                "for {bad_spec}, got: {err:?}"
            );
        }

        #[cfg(unix)]
        {
            let link_path = ws.dir.join("link.wasm");
            std::os::unix::fs::symlink(&outside_wasm, &link_path).expect("create symlink");
            std::fs::write(
                ws.dir.join("cordis.yml"),
                "- id: bad-sym\n  name: ./link.wasm\n",
            )
            .expect("write yml");
            let (fs, _mount) = ws.fs();
            let err = Include::start(
                Context::new(),
                fs,
                IncludeConfig {
                    path: "cordis.yml".into(),
                    ..Default::default()
                },
                ComponentMap::new(),
            )
            .await
            .err()
            .expect("must reject symlink escape");
            assert!(
                matches!(err, IncludeError::Host(ref h) if h.code == "WASM_PATH_OUTSIDE_BASE_DIR"),
                "got: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn rejects_inline_override_of_signed_sidecar_manifest() {
        let ws = TempDir::new("signed-sidecar");
        std::fs::write(ws.dir.join("signed.wasm"), minimal_component_wasm()).expect("write wasm");
        let mut sidecar = WasmPluginManifest::new("signed-plugin");
        sidecar.allowed_events.insert("safe/event".into());
        sidecar.signature = Some(WasmManifestSignature {
            algorithm: "ed25519".into(),
            public_key: vec![0u8; 32],
            signature: vec![1u8; 64],
        });
        let bytes = postcard::to_allocvec(&sidecar).expect("encode sidecar");
        std::fs::write(ws.dir.join("signed.wasm.postcard"), bytes).expect("write sidecar");
        std::fs::write(
            ws.dir.join("cordis.yml"),
            "- id: s1\n  name: ./signed.wasm\n  events:\n    - evil/event\n",
        )
        .expect("write yml");

        let (fs, _mount) = ws.fs();
        let err = Include::start(
            Context::new(),
            fs,
            IncludeConfig {
                path: "cordis.yml".into(),
                ..Default::default()
            },
            ComponentMap::new(),
        )
        .await
        .err()
        .expect("must reject inline override of signed sidecar");
        assert!(
            matches!(err, IncludeError::Host(ref h) if h.code == "INVALID_WASM_MANIFEST" && h.message.contains("signed sidecar")),
            "got: {err:?}"
        );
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
                    (
                        "retries",
                        obj([
                            ("type", ConfigValue::String("integer".into())),
                            ("required", ConfigValue::Bool(true)),
                            ("secret", ConfigValue::Bool(true)),
                            ("default", ConfigValue::Int(3)),
                        ]),
                    ),
                    (
                        "prefix",
                        obj([
                            ("type", ConfigValue::String("string".into())),
                            ("default", ConfigValue::String("ok".into())),
                        ]),
                    ),
                    (
                        "nested",
                        obj([
                            ("type", ConfigValue::String("object".into())),
                            (
                                "default",
                                obj([(
                                    "items",
                                    ConfigValue::Array(vec![
                                        ConfigValue::Int(1),
                                        ConfigValue::Bool(true),
                                        ConfigValue::Float(2.5),
                                    ]),
                                )]),
                            ),
                        ]),
                    ),
                ]),
            ),
        ]);

        let manifest = parse_decl_wasm_manifest(&decl).expect("parse shorthand config_schema");
        let schema = manifest.config_schema.as_ref().expect("config_schema");
        assert!(!schema.strict);
        assert_eq!(
            schema.fields["label"].field_type,
            WasmConfigFieldType::String
        );
        assert_eq!(schema.fields["count"].field_type, WasmConfigFieldType::Int);
        assert_eq!(
            schema.fields["ratio"].field_type,
            WasmConfigFieldType::Float
        );
        assert_eq!(
            schema.fields["amount"].field_type,
            WasmConfigFieldType::Number
        );
        assert_eq!(
            schema.fields["score"].field_type,
            WasmConfigFieldType::Number
        );
        assert_eq!(
            schema.fields["enabled"].field_type,
            WasmConfigFieldType::Bool
        );
        assert_eq!(schema.fields["tags"].field_type, WasmConfigFieldType::Array);
        assert_eq!(
            schema.fields["meta"].field_type,
            WasmConfigFieldType::Object
        );

        let retries = &schema.fields["retries"];
        assert_eq!(retries.field_type, WasmConfigFieldType::Int);
        assert!(retries.required);
        assert!(retries.secret);
        assert_eq!(retries.default, Some(ConfigValue::Int(3)));
        assert_eq!(
            schema.fields["prefix"].default,
            Some(ConfigValue::String("ok".into()))
        );
        assert!(matches!(
            schema.fields["nested"].default,
            Some(ConfigValue::Object(_))
        ));

        // `retries` is required but has a non-null default, so omitting it is valid;
        // `number`/`num` accept both int and float, while `i64` rejects float.
        let valid_cfg = obj([
            ("count", ConfigValue::Int(10)),
            ("ratio", ConfigValue::Float(1.5)),
            ("amount", ConfigValue::Int(42)),
            ("score", ConfigValue::Float(9.25)),
        ]);
        validate_decl_wasm_config("./schema.wasm", Some(&valid_cfg), schema)
            .expect("valid numeric config");

        let bad_int_cfg = obj([("count", ConfigValue::Float(1.5))]);
        assert!(validate_decl_wasm_config("./schema.wasm", Some(&bad_int_cfg), schema).is_err());
    }

    #[test]
    fn parses_camel_case_aliases_inject_map_raw_value_hex_signature_and_null_stripping() {
        let blake3_upper = "A".repeat(64);
        let sha256_upper = "B".repeat(64);
        let decl = ConfigValue::RawValue(Box::new(obj([
            ("id", ConfigValue::String("alias-plugin".into())),
            ("name", ConfigValue::String("./alias.wasm".into())),
            (
                "inject",
                ConfigValue::RawValue(Box::new(obj([
                    (" logger ", ConfigValue::Bool(true)),
                    ("disabled", ConfigValue::Bool(false)),
                    ("ignored", ConfigValue::Null),
                    ("fs", obj([("required", ConfigValue::Bool(true))])),
                ]))),
            ),
            (
                "allowed_events",
                ConfigValue::Array(vec![
                    ConfigValue::String(" app/a ".into()),
                    ConfigValue::String("   ".into()),
                ]),
            ),
            (
                "allowedOutboundHosts",
                ConfigValue::String("api.example.com".into()),
            ),
            (
                "allowedEnv",
                ConfigValue::Array(vec![ConfigValue::String("APP_ENV".into())]),
            ),
            ("allowedKvStores", ConfigValue::String("cache".into())),
            ("allowedVariables", ConfigValue::String("SITE_URL".into())),
            ("fsRoot", ConfigValue::String("plugins/alias".into())),
            ("profile", ConfigValue::String("standard".into())),
            (
                "limits",
                obj([
                    ("max_memory_bytes", ConfigValue::Int(1_048_576)),
                    ("max_instances", ConfigValue::Null),
                ]),
            ),
            (
                "wasi",
                obj([
                    ("stdio_mode", ConfigValue::String("bounded_logger".into())),
                    ("allow_stdout", ConfigValue::Null),
                    ("allow_stderr", ConfigValue::Bool(true)),
                    ("env", obj([("FOO", ConfigValue::String("bar".into()))])),
                    (
                        "args",
                        ConfigValue::Array(vec![ConfigValue::String("--flag".into())]),
                    ),
                ]),
            ),
            (
                "configSchema",
                obj([
                    ("strict", ConfigValue::Bool(true)),
                    (
                        "fields",
                        obj([("mode", ConfigValue::String("string".into()))]),
                    ),
                ]),
            ),
            (
                "signature",
                obj([
                    ("algorithm", ConfigValue::String("ed25519".into())),
                    ("publicKey", ConfigValue::String("0a0b0c0d".into())),
                    ("signature", ConfigValue::String("deadbeef".into())),
                ]),
            ),
            (
                "expected_blake3",
                ConfigValue::String(format!("  {blake3_upper}  ")),
            ),
            (
                "expected_sha256",
                ConfigValue::String(format!("  {sha256_upper}  ")),
            ),
        ])));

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
        assert_eq!(
            m.limits.as_ref().and_then(|l| l.max_memory_bytes),
            Some(1_048_576)
        );
        assert_eq!(m.limits.as_ref().and_then(|l| l.max_instances), None);
        let wasi = m.wasi.as_ref().expect("wasi");
        assert_eq!(wasi.stdio_mode, WasmWasiStdioMode::BoundedLogger);
        assert!(!wasi.allow_stdout);
        assert!(wasi.allow_stderr);
        assert_eq!(wasi.env.get("FOO").map(String::as_str), Some("bar"));
        assert_eq!(wasi.args, vec!["--flag".to_owned()]);
        let schema = m.config_schema.as_ref().expect("config_schema");
        assert!(schema.strict);
        assert_eq!(
            schema.fields["mode"].field_type,
            WasmConfigFieldType::String
        );
        let sig = m.signature.as_ref().expect("signature");
        assert_eq!(sig.algorithm, "ed25519");
        assert_eq!(sig.public_key, vec![0x0a, 0x0b, 0x0c, 0x0d]);
        assert_eq!(sig.signature, vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(
            m.expected_blake3.as_deref(),
            Some(blake3_upper.to_ascii_lowercase().as_str())
        );
        assert_eq!(
            m.expected_sha256.as_deref(),
            Some(sha256_upper.to_ascii_lowercase().as_str())
        );
    }

    #[test]
    fn rejects_unknown_limits_and_wasi_fields_and_invalid_hex_signature() {
        let bad_limits = obj([
            ("name", ConfigValue::String("./bad.wasm".into())),
            ("limits", obj([("bogus_limit", ConfigValue::Int(10))])),
        ]);
        let err = parse_decl_wasm_manifest(&bad_limits).expect_err("unknown limits field");
        assert!(err.to_string().contains("invalid wasm manifest"), "{err}");

        let bad_wasi = obj([
            ("name", ConfigValue::String("./bad.wasm".into())),
            ("wasi", obj([("bogus_wasi", ConfigValue::Bool(true))])),
        ]);
        let err = parse_decl_wasm_manifest(&bad_wasi).expect_err("unknown wasi field");
        assert!(err.to_string().contains("invalid wasm manifest"), "{err}");

        let bad_sig = obj([
            ("name", ConfigValue::String("./bad.wasm".into())),
            (
                "signature",
                obj([
                    ("algorithm", ConfigValue::String("ed25519".into())),
                    ("publicKey", ConfigValue::String("zzzz".into())),
                    ("signature", ConfigValue::String("deadbeef".into())),
                ]),
            ),
        ]);
        let err = parse_decl_wasm_manifest(&bad_sig).expect_err("invalid hex signature");
        assert!(err.to_string().contains("invalid wasm manifest"), "{err}");

        let bad_schema = obj([
            ("name", ConfigValue::String("./bad.wasm".into())),
            (
                "config_schema",
                obj([("x", ConfigValue::String("not_a_type".into()))]),
            ),
        ]);
        assert!(parse_decl_wasm_manifest(&bad_schema).is_err());
    }

    #[tokio::test]
    async fn signed_sidecar_postcard_round_trip_and_fill_vs_override_semantics() {
        let ws = TempDir::new("signed-fill");
        let wasm_bytes = minimal_component_wasm();
        std::fs::write(ws.dir.join("signed.wasm"), &wasm_bytes).expect("write wasm");

        let mut schema = WasmConfigSchema::new().with_strict(true);
        schema.fields.insert(
            "retries".into(),
            WasmConfigFieldSchema::required(WasmConfigFieldType::Int)
                .with_secret(true)
                .with_default(ConfigValue::Int(5)),
        );
        schema.fields.insert(
            "weight".into(),
            WasmConfigFieldSchema::optional(WasmConfigFieldType::Number),
        );

        let mut sidecar = WasmPluginManifest::new("signed-plugin")
            .with_limits(WasmManifestLimits {
                max_memory_bytes: Some(2 * 1024 * 1024),
                ..WasmManifestLimits::default()
            })
            .with_wasi(
                WasmWasiPolicy::bounded_logger()
                    .with_env("MODE", "prod")
                    .with_arg("--strict"),
            )
            .with_config_schema(schema)
            .with_signature(WasmManifestSignature {
                algorithm: "ed25519".into(),
                public_key: vec![0xaa; 32],
                signature: vec![0xbb; 64],
            });
        sidecar.allowed_events.insert("safe/event".into());

        // Verify binary postcard sidecar round-trip preserves every field exactly.
        let bytes = postcard::to_allocvec(&sidecar).expect("encode sidecar");
        let decoded: WasmPluginManifest = postcard::from_bytes(&bytes).expect("decode sidecar");
        assert_eq!(decoded, sidecar);

        std::fs::write(ws.dir.join("signed.wasm.postcard"), &bytes).expect("write sidecar");

        // Inline override of `limits` on a signed sidecar must be rejected.
        std::fs::write(
            ws.dir.join("cordis.yml"),
            "- id: s1\n  name: ./signed.wasm\n  limits:\n    max_memory_bytes: 4194304\n",
        )
        .expect("write yml");
        let (fs, _mount) = ws.fs();
        let err = Include::start(
            Context::new(),
            fs,
            IncludeConfig {
                path: "cordis.yml".into(),
                ..Default::default()
            },
            ComponentMap::new(),
        )
        .await
        .err()
        .expect("must reject inline limits override of signed sidecar");
        assert!(
            matches!(err, IncludeError::Host(ref h) if h.code == "INVALID_WASM_MANIFEST" && h.message.contains("signed sidecar")),
            "got: {err:?}"
        );

        // Inline `blake3` filling `None` on a signed sidecar is permitted and loads cleanly.
        let digest = cordis_core::integrity::blake3_hash(&wasm_bytes).to_hex();
        std::fs::write(
            ws.dir.join("cordis.yml"),
            format!("- id: s1\n  name: ./signed.wasm\n  blake3: {digest}\n"),
        )
        .expect("write yml");
        let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Minimal)
            .expect("loader")
            .with_signature_verifier(Arc::new(|_, _, _| Ok(())))
            .with_module_root(ws.dir.clone());
        let (fs, _mount) = ws.fs();
        let inc = Include::start_with_wasm_loader(
            Context::new(),
            fs,
            IncludeConfig {
                path: "cordis.yml".into(),
                ..Default::default()
            },
            ComponentMap::new(),
            loader,
            None,
        )
        .await
        .expect("inline blake3 fill on signed sidecar should succeed");
        inc.settle().await.expect("settle");
        inc.dispose().await.expect("dispose");
    }
}
