#![cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_core::{Context, FiberState};
use cordis_fs::{Fs, FsProvider, LocalFs};
use cordis_include::GroupAction;
use cordis_include::host::validate_wasm_actions_sync;
use cordis_include::{ComponentMap, Include, IncludeConfig};
use cordis_package_wasm::manifest::DEFAULT_MAX_SIDECAR_MANIFEST_BYTES;
use cordis_package_wasm::{WasmPluginLoader, WasmPluginManifest, WasmTrustPolicy, encode_postcard};
use cordis_spec::ConfigValue;
use url::Url;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("cordis-include-sidecar-{prefix}-{pid}-{id}"));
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

fn local_fs() -> Fs {
    let fs = Fs::new();
    let guard = fs.mount("file:", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>);
    std::mem::forget(guard);
    fs
}

fn build_minimal_component_wasm() -> Vec<u8> {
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
    wat::parse_str(wat).expect("valid minimal component WAT")
}

fn create_wasm_action(specifier: &str) -> GroupAction {
    let entries = [
        ("id".to_owned(), ConfigValue::String("p1".to_owned())),
        ("name".to_owned(), ConfigValue::String(specifier.to_owned())),
    ];
    GroupAction::Create {
        id: "p1".to_owned(),
        config: ConfigValue::object(entries.to_vec()),
    }
}

#[tokio::test]
async fn include_loads_valid_confined_sidecar_and_absent_sidecar() {
    let temp = TempDir::new("valid-and-absent");
    let workspace = temp.path.join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();

    let wasm_bytes = build_minimal_component_wasm();
    let with_sidecar = workspace.join("with-sidecar.wasm");
    let without_sidecar = workspace.join("without-sidecar.wasm");
    std::fs::write(&with_sidecar, &wasm_bytes).unwrap();
    std::fs::write(&without_sidecar, &wasm_bytes).unwrap();

    let manifest = WasmPluginManifest::new("confined-ok").with_allowed_events(["evt.ok"]);
    std::fs::write(
        workspace.join("with-sidecar.wasm.postcard"),
        encode_postcard(&manifest).unwrap(),
    )
    .unwrap();

    let config_path = workspace.join("cordis.yml");
    let yaml = r#"- id: p-with
  name: ./with-sidecar.wasm
- id: p-without
  name: ./without-sidecar.wasm
"#;
    std::fs::write(&config_path, yaml).unwrap();

    let config_url = Url::from_file_path(&config_path).unwrap();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let include = Include::start_with_wasm_loader(
        Context::new(),
        local_fs(),
        IncludeConfig {
            path: config_url.to_string(),
            watch: false,
            ..IncludeConfig::default()
        },
        ComponentMap::new(),
        loader,
        None,
    )
    .await
    .expect("valid confined sidecar and absent sidecar must load");

    include.settle().await.unwrap();

    for (id, fiber) in include.children() {
        assert_eq!(
            fiber.state(),
            FiberState::Active,
            "plugin `{id}` should be active"
        );
    }

    include.dispose().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn include_rejects_escaping_and_dangling_sidecar_symlinks() {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new("symlink-escape");
    let workspace = temp.path.join("workspace");
    let outside = temp.path.join("outside");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let wasm_bytes = build_minimal_component_wasm();
    let outside_manifest = WasmPluginManifest::new("outside-secret");
    let outside_sidecar = outside.join("secret.postcard");
    std::fs::write(
        &outside_sidecar,
        encode_postcard(&outside_manifest).unwrap(),
    )
    .unwrap();

    // 1. Escaping symlink sidecar.
    let esc_wasm = workspace.join("escape.wasm");
    std::fs::write(&esc_wasm, &wasm_bytes).unwrap();
    symlink(&outside_sidecar, workspace.join("escape.wasm.postcard")).unwrap();

    // 2. Dangling symlink sidecar.
    let dangling_wasm = workspace.join("dangling.wasm");
    std::fs::write(&dangling_wasm, &wasm_bytes).unwrap();
    symlink(
        outside.join("missing.postcard"),
        workspace.join("dangling.wasm.postcard"),
    )
    .unwrap();

    for (label, specifier) in [
        ("escaping sidecar symlink", "./escape.wasm"),
        ("dangling sidecar symlink", "./dangling.wasm"),
    ] {
        // Sync validation path rejects it.
        let sync_err = validate_wasm_actions_sync(
            &[create_wasm_action(specifier)],
            Some(&workspace),
            None,
            &ComponentMap::new(),
            None,
        )
        .err()
        .unwrap_or_else(|| panic!("{label}: sync validation must reject"));
        assert_eq!(sync_err.code, "INVALID_WASM_MANIFEST");

        // Async Include startup path rejects it.
        let config_path = workspace.join("cordis.yml");
        std::fs::write(&config_path, format!("- id: bad\n  name: {specifier}\n")).unwrap();
        let config_url = Url::from_file_path(&config_path).unwrap();
        let loader = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

        let err = match Include::start_with_wasm_loader(
            Context::new(),
            local_fs(),
            IncludeConfig {
                path: config_url.to_string(),
                watch: false,
                ..IncludeConfig::default()
            },
            ComponentMap::new(),
            loader,
            None,
        )
        .await
        {
            Ok(_) => panic!("{label}: Include::start_with_wasm_loader must reject"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("INVALID_WASM_MANIFEST"),
            "{label}: expected INVALID_WASM_MANIFEST, got {err}"
        );
    }
}

#[tokio::test]
async fn include_rejects_oversized_and_directory_sidecars() {
    let temp = TempDir::new("oversized-and-dir");
    let workspace = temp.path.join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();

    let wasm_bytes = build_minimal_component_wasm();

    // 1. Oversized sidecar.
    let big_wasm = workspace.join("big.wasm");
    std::fs::write(&big_wasm, &wasm_bytes).unwrap();
    std::fs::write(
        workspace.join("big.wasm.postcard"),
        vec![0xCC; DEFAULT_MAX_SIDECAR_MANIFEST_BYTES + 1],
    )
    .unwrap();

    // 2. Directory at sidecar path.
    let dir_wasm = workspace.join("dir.wasm");
    std::fs::write(&dir_wasm, &wasm_bytes).unwrap();
    std::fs::create_dir_all(workspace.join("dir.wasm.postcard")).unwrap();

    for (label, specifier) in [
        ("oversized sidecar", "./big.wasm"),
        ("directory sidecar", "./dir.wasm"),
    ] {
        // Sync validation path rejects it.
        let sync_err = validate_wasm_actions_sync(
            &[create_wasm_action(specifier)],
            Some(&workspace),
            None,
            &ComponentMap::new(),
            None,
        )
        .err()
        .unwrap_or_else(|| panic!("{label}: sync validation must reject"));
        assert_eq!(sync_err.code, "INVALID_WASM_MANIFEST");

        // Async Include startup path rejects it.
        let config_path = workspace.join("cordis.yml");
        std::fs::write(&config_path, format!("- id: bad\n  name: {specifier}\n")).unwrap();
        let config_url = Url::from_file_path(&config_path).unwrap();
        let loader = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

        let err = match Include::start_with_wasm_loader(
            Context::new(),
            local_fs(),
            IncludeConfig {
                path: config_url.to_string(),
                watch: false,
                ..IncludeConfig::default()
            },
            ComponentMap::new(),
            loader,
            None,
        )
        .await
        {
            Ok(_) => panic!("{label}: Include::start_with_wasm_loader must reject"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("INVALID_WASM_MANIFEST"),
            "{label}: expected INVALID_WASM_MANIFEST, got {err}"
        );
    }
}
