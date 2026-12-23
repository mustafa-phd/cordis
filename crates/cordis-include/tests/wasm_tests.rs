use cordis_include::decl_wasm_manifest_schema;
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

    use cordis_core::Context;
    use cordis_fs::{Fs, FsProvider, LocalFs, MountGuard};
    use cordis_include::{
        ComponentMap, ConfigValue, Include, IncludeConfig, IncludeError,
        lower_config_value_to_entries, parse_decl_wasm_manifest, validate_decl_wasm_config,
    };
    use cordis_package_wasm::{
        WasmManifestSignature, WasmPluginLoader, WasmPluginManifest, WasmResourceProfile,
        WasmTrustPolicy,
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
}
