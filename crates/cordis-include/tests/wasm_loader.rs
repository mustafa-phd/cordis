#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use cordis_config_core::ConfigValue;
use cordis_core::{Context, FiberState};
use cordis_fs::{Fs, FsProvider};
use cordis_fs_memory::{MemoryFs, MemoryTree};
use cordis_include::{ComponentMap, Include, IncludeConfig};
use cordis_wasm_host::WasmPluginLoader;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("cordis-include-{prefix}-{pid}-{id}"));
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

/// Builds a Component Model `.wasm` binary whose `lifecycle.init(config)` echoes the raw
/// `WasmPluginConfig` (`postcard`) bytes directly back to the host.
fn build_config_echo_plugin_wasm() -> Vec<u8> {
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
    wat::parse_str(wat).expect("valid config-echo component WAT")
}

#[tokio::test]
async fn include_compiles_declarative_wasm_plugin_passes_postcard_config_and_reaches_active() {
    let temp = TempDir::new("wasm-decl");
    let wasm_path = temp.path.join("echo-config.wasm");
    std::fs::write(&wasm_path, build_config_echo_plugin_wasm()).unwrap();
    let canonical_path = std::fs::canonicalize(&wasm_path).unwrap();

    let yaml = format!(
        "- id: wasm-echo\n  name: {}\n  config:\n    greeting: hello-wasm\n    retries: 3\n",
        wasm_path.display()
    );

    let mut tree = BTreeMap::new();
    tree.insert("cordis.yml".to_owned(), MemoryTree::text(yaml));
    let mem = Arc::new(MemoryFs::new());
    mem.populate("memory:///", &tree).unwrap();
    let fs = Fs::new();
    let guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>);
    std::mem::forget(guard);

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults().unwrap();
    let include = Include::start_with_wasm_loader(
        ctx,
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

    // Verify child fiber reached FiberState::Active.
    let children = include.children();
    assert_eq!(children.len(), 1);
    assert_eq!(children[0].0, "wasm-echo");
    assert_eq!(children[0].1.state(), FiberState::Active);

    // Verify canonical path was recorded in WasmPluginTable and lifecycle.init received postcard config.
    let table = include.wasm_plugins();
    assert_eq!(table.len(), 1);
    assert_eq!(table.paths(), vec![canonical_path.clone()]);

    let active = table
        .get(&canonical_path)
        .expect("active wasm plugin recorded");
    let handle = active
        .observer
        .latest_handle()
        .expect("plugin initialized with handle");
    let echoed_cfg: ConfigValue = handle
        .decode_init_output()
        .expect("init output must decode as postcard ConfigValue");
    assert_eq!(
        echoed_cfg.get("greeting").and_then(ConfigValue::as_str),
        Some("hello-wasm")
    );
    assert_eq!(echoed_cfg.get("retries"), Some(&ConfigValue::Int(3)));

    include.dispose().await.unwrap();
    assert!(
        active.observer.drop_tracker().all_dropped(),
        "Wasmtime store should drop cleanly on Include::dispose"
    );
}
