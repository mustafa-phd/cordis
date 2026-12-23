#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

mod common;

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use cordis_core::{Context, FiberOptions, FiberState};
use cordis_fs::local::LocalFs;
use cordis_fs::memory::{MemoryFs, MemoryTree};
use cordis_fs::{Fs, FsProvider};
use cordis_package_wasm::{
    WasmFsScope, WasmHostError, WasmManifestLimits, WasmManifestSignature, WasmPluginConfig,
    WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmResourceLimits, WasmRpcService,
    WasmSignatureVerifier, WasmTrustPolicy, WasmWasiPolicy, WasmWasiStdioMode, decode_postcard,
    encode_postcard, sha256_hex,
};
use serde::{Deserialize, Serialize};
use url::Url;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("cordis-wasm-manifest-{prefix}-{pid}-{id}"));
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

fn make_sig_verifier(
    expected_algo: &'static str,
    calls: Arc<AtomicUsize>,
    accept: bool,
) -> WasmSignatureVerifier {
    Arc::new(
        move |_wasm_bytes: &[u8],
              _manifest: &WasmPluginManifest,
              signature: &WasmManifestSignature| {
            calls.fetch_add(1, Ordering::SeqCst);
            if !accept {
                return Err("signature rejected by test verifier".to_owned());
            }
            if signature.algorithm != expected_algo {
                return Err(format!("unexpected algorithm {}", signature.algorithm));
            }
            Ok(())
        },
    )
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
        max_active_timers: 8,
        min_timer_interval_ms: 50,
        initial_fuel: Some(100_000),
        dispose_fuel: Some(10_000),
        epoch_deadline: Some(5),
        ..WasmResourceLimits::default()
    };

    // Tightening below host ceiling succeeds.
    let tighter = WasmManifestLimits {
        max_memory_bytes: Some(4 * 1024 * 1024),
        max_table_elements: Some(500),
        max_payload_bytes: Some(256),
        max_subscriptions: Some(2),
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
    assert_eq!(resolved.max_active_timers, 1);
    assert_eq!(resolved.min_timer_interval_ms, 200);
    assert_eq!(resolved.initial_fuel, Some(10_000));
    assert_eq!(resolved.dispose_fuel, Some(1_000));
    assert_eq!(resolved.epoch_deadline, Some(2));

    // Requesting looser limits than host ceiling clamps to the ceiling (and timer floor upward).
    let looser = WasmManifestLimits {
        max_memory_bytes: Some(128 * 1024 * 1024),
        max_table_elements: Some(99_999),
        max_payload_bytes: Some(1024 * 1024),
        max_subscriptions: Some(1024),
        max_active_timers: Some(1024),
        min_timer_interval_ms: Some(1),
        initial_fuel: Some(999_999_999),
        dispose_fuel: Some(999_999_999),
        epoch_deadline: Some(100),
        ..WasmManifestLimits::default()
    };
    let clamped = ceiling.apply_manifest_limits(&looser).unwrap();
    assert_eq!(clamped, ceiling);

    // Zero limits fail fast with InvalidManifest.
    let zero_mem = WasmManifestLimits {
        max_memory_bytes: Some(0),
        ..WasmManifestLimits::default()
    };
    assert!(matches!(
        ceiling.apply_manifest_limits(&zero_mem),
        Err(WasmHostError::InvalidManifest(_))
    ));

    let zero_payload = WasmManifestLimits {
        max_payload_bytes: Some(0),
        ..WasmManifestLimits::default()
    };
    assert!(matches!(
        ceiling.apply_manifest_limits(&zero_payload),
        Err(WasmHostError::InvalidManifest(_))
    ));
}

#[test]
fn manifest_fs_scope_rejects_traversal_schemes_absolute_missing_scope_and_symlink_escape() {
    let temp = TempDir::new("fs-subscope");
    let workspace = temp.path.join("workspace");
    let outside = temp.path.join("outside");
    std::fs::create_dir_all(workspace.join("plugin-a")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("secret.txt"), "top-secret").unwrap();

    let fs = Fs::new();
    let _guard = fs.mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>);
    let ws_url = Url::from_directory_path(&workspace).unwrap();
    let ws_scope = WasmFsScope::new(fs, ws_url).unwrap();

    // Valid relative sub-root succeeds.
    assert!(ws_scope.sub_scope("plugin-a").is_ok());

    // Traversal, absolute paths, URL schemes, NUL, and Windows drive letters are rejected.
    for bad in [
        "",
        "../outside",
        "plugin-a/../../outside",
        "/etc/passwd",
        "file:///etc/passwd",
        "memory:///foo",
        "C:\\Windows",
        "plugin\0a",
    ] {
        assert!(
            matches!(
                ws_scope.sub_scope(bad),
                Err(WasmHostError::InvalidManifest(_) | WasmHostError::CapabilityDenied(_))
            ),
            "expected sub_scope({bad:?}) to be rejected"
        );
    }

    // Symlink pointing outside workspace root is rejected.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, workspace.join("escape-link")).unwrap();
        assert!(
            matches!(
                ws_scope.sub_scope("escape-link"),
                Err(WasmHostError::CapabilityDenied(_))
            ),
            "symlink escaping workspace root must be rejected"
        );
    }

    // Loader without a workspace fs_scope rejects manifests requesting fs_root.
    let loader_no_fs = WasmPluginLoader::with_defaults().unwrap();
    let manifest_with_fs = WasmPluginManifest::new("needs-fs").with_fs_root("plugin-a");
    assert!(matches!(
        loader_no_fs.resolve_manifest_fs_scope(&manifest_with_fs),
        Err(WasmHostError::CapabilityDenied(_) | WasmHostError::InvalidManifest(_))
    ));
}

/// Builds a Component Model `.wasm` binary that calls `cordis:plugin/fs@0.1.0#mkdir`
/// followed by `cordis:plugin/fs@0.1.0#write-file` during `lifecycle.init`.
fn build_fs_mkdir_and_write_plugin_wasm(dir_path: &str, file_path: &str, data: &[u8]) -> Vec<u8> {
    let escape = |bytes: &[u8]| -> String {
        let mut out = String::with_capacity(bytes.len() * 3);
        for &b in bytes {
            out.push_str(&format!("\\{b:02x}"));
        }
        out
    };
    let dir_hex = escape(dir_path.as_bytes());
    let dir_len = dir_path.len();
    let file_hex = escape(file_path.as_bytes());
    let file_len = file_path.len();
    let data_hex = escape(data);
    let data_len = data.len();

    let wat = format!(
        r#"
(component
  (import "cordis:plugin/fs@0.1.0" (instance $fs
    (export "mkdir" (func (param "virtual-path" string) (param "recursive" bool) (result (result (error string)))))
    (export "write-file" (func (param "virtual-path" string) (param "data" (list u8)) (result (result (error string)))))
  ))

  (core module $mem_mod
    (memory (export "memory") 2)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))

  (alias export $fs "mkdir" (func $fs_mkdir))
  (alias export $fs "write-file" (func $fs_write))
  (core func $core_fs_mkdir (canon lower (func $fs_mkdir) (memory $memory) (realloc $realloc)))
  (core func $core_fs_write (canon lower (func $fs_write) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "fs_mkdir" (func $fs_mkdir (param i32 i32 i32 i32)))
    (import "env" "fs_write" (func $fs_write (param i32 i32 i32 i32 i32)))

    (data (i32.const 64) "{dir_hex}")
    (data (i32.const 512) "{file_hex}")
    (data (i32.const 1024) "{data_hex}")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (call $fs_mkdir
        (i32.const 64) (i32.const {dir_len})
        (i32.const 1)
        (i32.const 256)
      )
      (if (i32.load8_u (i32.const 256))
        (then (return (i32.const 256)))
      )
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (call $fs_write
        (i32.const 512) (i32.const {file_len})
        (i32.const 1024) (i32.const {data_len})
        (i32.const 256)
      )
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

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "fs_mkdir" (func $core_fs_mkdir))
      (export "fs_write" (func $core_fs_write))
    ))
  ))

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
"#
    );

    common::parse_v2_component_wat(&wat)
}

#[tokio::test]
async fn manifest_fs_scope_blocks_symlink_ancestors_dangling_links_and_post_creation_swaps() {
    let temp = TempDir::new("fs-symlink-boundary");
    let workspace = temp.path.join("workspace");
    let outside = temp.path.join("outside");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("secret.txt"), "top-secret").unwrap();

    let fs = Fs::new();
    let _guard = fs.mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>);
    let ws_url = Url::from_directory_path(&workspace).unwrap();
    let ws_scope = WasmFsScope::new(fs.clone(), ws_url).unwrap();

    // Missing parent workspace root must fail closed on `sub_scope`.
    let missing_ws_url = Url::from_directory_path(temp.path.join("does-not-exist")).unwrap();
    let missing_ws_scope = WasmFsScope::new(fs.clone(), missing_ws_url).unwrap();
    assert!(matches!(
        missing_ws_scope.sub_scope("plugin-a"),
        Err(WasmHostError::CapabilityDenied(_))
    ));

    #[cfg(unix)]
    {
        // 1. Missing child path under an external symlink (`escape-link/missing`) is rejected.
        std::os::unix::fs::symlink(&outside, workspace.join("escape-link")).unwrap();
        for escaping in ["escape-link/missing", "escape-link/nested/missing"] {
            assert!(
                matches!(
                    ws_scope.sub_scope(escaping),
                    Err(WasmHostError::CapabilityDenied(_))
                ),
                "missing child under external symlink ({escaping}) must be rejected"
            );
        }

        // 2. Dangling external symlinks (absolute and relative) are rejected.
        std::os::unix::fs::symlink(outside.join("nonexistent"), workspace.join("dangling-abs"))
            .unwrap();
        std::os::unix::fs::symlink("../outside/nonexistent", workspace.join("dangling-rel"))
            .unwrap();
        for dangling in ["dangling-abs", "dangling-abs/child", "dangling-rel"] {
            assert!(
                matches!(
                    ws_scope.sub_scope(dangling),
                    Err(WasmHostError::CapabilityDenied(_))
                ),
                "dangling external symlink ({dangling}) must be rejected"
            );
        }

        // 3. Symlink loops are bounded and rejected.
        std::os::unix::fs::symlink(workspace.join("loop-b"), workspace.join("loop-a")).unwrap();
        std::os::unix::fs::symlink(workspace.join("loop-a"), workspace.join("loop-b")).unwrap();
        assert!(matches!(
            ws_scope.sub_scope("loop-a"),
            Err(WasmHostError::CapabilityDenied(_))
        ));
    }

    // 4. Valid missing workspace sub-root succeeds, and guest `mkdir` + `write_file` succeed.
    let fresh_scope = ws_scope
        .sub_scope("fresh-plugin")
        .expect("valid missing sub-root inside workspace must succeed");
    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_fs_scope(ws_scope.clone());
    let fresh_manifest = WasmPluginManifest::new("fresh-plugin").with_fs_root("fresh-plugin");
    let mkdir_write_wasm =
        build_fs_mkdir_and_write_plugin_wasm("", "hello.txt", b"created-inside-workspace");
    let compiled = loader
        .compile_bytes_with_manifest(&fresh_manifest, &mkdir_write_wasm)
        .unwrap();
    let comp = loader
        .into_component_with_manifest(compiled, &fresh_manifest, None)
        .unwrap();
    let fiber = ctx
        .components()
        .use_component_with(
            comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    fiber.settle().await;
    assert_eq!(fiber.state(), FiberState::Active);
    assert_eq!(
        std::fs::read(workspace.join("fresh-plugin/hello.txt")).unwrap(),
        b"created-inside-workspace"
    );
    assert!(fresh_scope.canonical_root_url().await.is_ok());
    let _ = fiber.dispose().await;

    // 5. Post-creation symlink swaps: replacing a valid sub-root with an external symlink after
    // `sub_scope` returns must be denied by `canonical_root_url`, `resolve_canonical`, and guest calls.
    #[cfg(unix)]
    {
        // Case A: Swap before `canonical_root` is cached.
        let swap_before_dir = workspace.join("swap-before");
        std::fs::create_dir_all(&swap_before_dir).unwrap();
        let swap_before_scope = ws_scope.sub_scope("swap-before").unwrap();
        std::fs::remove_dir(&swap_before_dir).unwrap();
        std::os::unix::fs::symlink(&outside, &swap_before_dir).unwrap();

        assert!(
            swap_before_scope.canonical_root_url().await.is_err(),
            "canonical_root_url must deny root swapped to external symlink"
        );
        assert!(
            swap_before_scope
                .resolve_canonical("secret.txt")
                .await
                .is_err(),
            "resolve_canonical must deny file access after pre-cache symlink swap"
        );

        let swap_loader = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
            .with_fs_scope(swap_before_scope);
        let swap_manifest = WasmPluginManifest::new("swap-reader").with_fs_root(".");
        let read_wasm = common::build_fs_reader_plugin_wasm("secret.txt");
        let swap_comp = swap_loader
            .into_component_with_manifest(
                swap_loader
                    .compile_bytes_with_manifest(&swap_manifest, &read_wasm)
                    .unwrap(),
                &swap_manifest,
                None,
            )
            .unwrap();
        let swap_fiber = ctx
            .components()
            .use_component_with(
                swap_comp,
                Arc::new(WasmPluginConfig::empty()),
                FiberOptions::default(),
            )
            .unwrap();
        swap_fiber.settle().await;
        assert_eq!(
            swap_fiber.state(),
            FiberState::Failed,
            "guest read_file must fail after post-creation symlink swap"
        );

        // Case B: Swap after `canonical_root` is already cached.
        let swap_after_dir = workspace.join("swap-after");
        std::fs::create_dir_all(&swap_after_dir).unwrap();
        let swap_after_scope = ws_scope.sub_scope("swap-after").unwrap();
        assert!(swap_after_scope.canonical_root_url().await.is_ok());
        std::fs::remove_dir(&swap_after_dir).unwrap();
        std::os::unix::fs::symlink(&outside, &swap_after_dir).unwrap();

        assert!(
            swap_after_scope
                .resolve_canonical("secret.txt")
                .await
                .is_err(),
            "resolve_canonical must deny file access after post-cache symlink swap"
        );
    }
}

#[tokio::test]
async fn sibling_plugins_have_isolated_manifest_capabilities_fs_roots_and_events() {
    // Set up an in-memory workspace with separate directories for plugin-a and plugin-b.
    let mut tree = BTreeMap::new();
    tree.insert(
        "plugin-a/data.txt".to_owned(),
        MemoryTree::text("hello-from-a"),
    );
    tree.insert(
        "plugin-b/secret.txt".to_owned(),
        MemoryTree::text("secret-from-b"),
    );
    let mem = Arc::new(MemoryFs::new());
    mem.populate("memory:///", &tree).unwrap();
    let fs = Fs::new();
    let _guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>);
    let ws_scope = WasmFsScope::new(fs, Url::parse("memory:///").unwrap()).unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_fs_scope(ws_scope);

    let ctx = Context::new();
    ctx.provide_named(
        "svc_a",
        Arc::new(WasmRpcService::new_sync("svc_a", |_method, payload| {
            let mut out = b"A:".to_vec();
            out.extend_from_slice(&payload);
            Ok(out)
        })),
    )
    .unwrap();
    ctx.provide_named(
        "svc_b",
        Arc::new(WasmRpcService::new_sync("svc_b", |_method, payload| {
            let mut out = b"B:".to_vec();
            out.extend_from_slice(&payload);
            Ok(out)
        })),
    )
    .unwrap();

    // 1. Plugin A: allowed svc_a, event "a:ping", fs_root "plugin-a", payload cap 64 bytes.
    let manifest_a = WasmPluginManifest::new("plugin-a")
        .with_inject(["svc_a"])
        .with_allowed_events(["a:ping"])
        .with_fs_root("plugin-a")
        .with_limits(WasmManifestLimits {
            max_payload_bytes: Some(64),
            ..WasmManifestLimits::default()
        });

    // 2. Plugin B: allowed svc_b, NO allowed events (deny-by-default), fs_root "plugin-b".
    let manifest_b = WasmPluginManifest::new("plugin-b")
        .with_inject(["svc_b"])
        .with_fs_root("plugin-b");

    // Plugin A calling svc_a succeeds; calling svc_b fails capability check.
    let wasm_call_a =
        common::build_service_calling_plugin_wasm_with_payload("svc_a", "ping", b"hi", None);
    let compiled_a = loader
        .compile_bytes_with_manifest(&manifest_a, &wasm_call_a)
        .unwrap();
    let obs_a = WasmPluginObserver::new();
    let comp_a = loader
        .into_component_with_manifest(compiled_a, &manifest_a, Some(obs_a.clone()))
        .unwrap();
    let fiber_a = ctx
        .components()
        .use_component_with(
            comp_a,
            Arc::new(WasmPluginConfig::from_raw(b"hi".to_vec())),
            FiberOptions::default(),
        )
        .unwrap();
    fiber_a.settle().await;
    assert_eq!(fiber_a.state(), FiberState::Active);
    assert_eq!(obs_a.latest_handle().unwrap().init_output_bytes(), b"A:hi");

    // Plugin A trying to call svc_b fails because manifest_a only declares svc_a.
    let wasm_call_b = common::build_service_calling_plugin_wasm("svc_b", "ping", None);
    let compiled_a_bad = loader
        .compile_bytes_with_manifest(&manifest_a, &wasm_call_b)
        .unwrap();
    let comp_a_bad = loader
        .into_component_with_manifest(compiled_a_bad, &manifest_a, None)
        .unwrap();
    let fiber_a_bad = ctx
        .components()
        .use_component_with(
            comp_a_bad,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    fiber_a_bad.settle().await;
    assert_eq!(fiber_a_bad.state(), FiberState::Failed);

    // Plugin A payload > 64 bytes is rejected by its tightened per-plugin manifest limit.
    let wasm_call_a_big =
        common::build_service_calling_plugin_wasm_with_payload("svc_a", "ping", &[b'x'; 80], None);
    let compiled_a_big = loader
        .compile_bytes_with_manifest(&manifest_a, &wasm_call_a_big)
        .unwrap();
    let comp_a_big = loader
        .into_component_with_manifest(compiled_a_big, &manifest_a, None)
        .unwrap();
    let fiber_a_big = ctx
        .components()
        .use_component_with(
            comp_a_big,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    fiber_a_big.settle().await;
    assert_eq!(fiber_a_big.state(), FiberState::Failed);

    // Plugin B with default payload limit succeeds on 80-byte payload to svc_b.
    let wasm_call_b_big =
        common::build_service_calling_plugin_wasm_with_payload("svc_b", "ping", &[b'x'; 80], None);
    let compiled_b_big = loader
        .compile_bytes_with_manifest(&manifest_b, &wasm_call_b_big)
        .unwrap();
    let comp_b_big = loader
        .into_component_with_manifest(compiled_b_big, &manifest_b, None)
        .unwrap();
    let fiber_b_big = ctx
        .components()
        .use_component_with(
            comp_b_big,
            Arc::new(WasmPluginConfig::from_raw(vec![b'x'; 80])),
            FiberOptions::default(),
        )
        .unwrap();
    fiber_b_big.settle().await;
    assert_eq!(fiber_b_big.state(), FiberState::Active);

    // Event isolation: Plugin A can emit "a:ping", Plugin B (empty allowed_events) is denied "a:ping".
    let wasm_emit_a = common::build_event_emit_plugin_wasm("a:ping");
    let comp_emit_a = loader
        .into_component_with_manifest(
            loader
                .compile_bytes_with_manifest(&manifest_a, &wasm_emit_a)
                .unwrap(),
            &manifest_a,
            None,
        )
        .unwrap();
    let f_emit_a = ctx
        .components()
        .use_component_with(
            comp_emit_a,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    f_emit_a.settle().await;
    assert_eq!(f_emit_a.state(), FiberState::Active);

    let comp_emit_b = loader
        .into_component_with_manifest(
            loader
                .compile_bytes_with_manifest(&manifest_b, &wasm_emit_a)
                .unwrap(),
            &manifest_b,
            None,
        )
        .unwrap();
    let f_emit_b = ctx
        .components()
        .use_component_with(
            comp_emit_b,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    f_emit_b.settle().await;
    assert_eq!(f_emit_b.state(), FiberState::Failed);

    // FS sub-scope isolation: Plugin A reads "data.txt" inside plugin-a/, cannot read "../plugin-b/secret.txt".
    let wasm_read_a = common::build_fs_reader_plugin_wasm("data.txt");
    let obs_fs_a = WasmPluginObserver::new();
    let comp_fs_a = loader
        .into_component_with_manifest(
            loader
                .compile_bytes_with_manifest(&manifest_a, &wasm_read_a)
                .unwrap(),
            &manifest_a,
            Some(obs_fs_a.clone()),
        )
        .unwrap();
    let f_fs_a = ctx
        .components()
        .use_component_with(
            comp_fs_a,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    f_fs_a.settle().await;
    assert_eq!(f_fs_a.state(), FiberState::Active);
    assert_eq!(
        obs_fs_a.latest_handle().unwrap().init_output_bytes(),
        b"hello-from-a"
    );

    let wasm_read_escape = common::build_fs_reader_plugin_wasm("../plugin-b/secret.txt");
    let comp_fs_escape = loader
        .into_component_with_manifest(
            loader
                .compile_bytes_with_manifest(&manifest_a, &wasm_read_escape)
                .unwrap(),
            &manifest_a,
            None,
        )
        .unwrap();
    let f_fs_escape = ctx
        .components()
        .use_component_with(
            comp_fs_escape,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    f_fs_escape.settle().await;
    assert_eq!(f_fs_escape.state(), FiberState::Failed);

    let _ = fiber_a.dispose().await;
    let _ = fiber_b_big.dispose().await;
    let _ = f_emit_a.dispose().await;
    let _ = f_fs_a.dispose().await;
}

#[tokio::test]
async fn manifest_sha256_and_signature_verifier_enforce_integrity_and_preserve_live_plugin_on_reload()
 {
    let wasm_v1 =
        common::build_static_plugin_wasm(&encode_postcard(&RevTag { rev: 1 }).unwrap(), &[]);
    let wasm_v2 =
        common::build_static_plugin_wasm(&encode_postcard(&RevTag { rev: 2 }).unwrap(), &[]);
    let hash_v1 = sha256_hex(&wasm_v1);
    let wrong_hash = "0".repeat(64);

    let calls = Arc::new(AtomicUsize::new(0));
    let accepting_verifier = make_sig_verifier("ml-dsa-65", Arc::clone(&calls), true);
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_signature_verifier(accepting_verifier);

    let sig = WasmManifestSignature {
        algorithm: "ml-dsa-65".to_owned(),
        public_key: vec![1, 2, 3, 4],
        signature: vec![0xde, 0xad, 0xbe, 0xef],
    };

    // Matching SHA-256 (uppercase to verify case-insensitivity) + valid signature succeeds.
    let manifest_v1 = WasmPluginManifest::new("signed-plugin")
        .with_expected_sha256(hash_v1.to_uppercase())
        .with_signature(sig.clone());
    let compiled_v1 = loader
        .compile_bytes_with_manifest(&manifest_v1, &wasm_v1)
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Mismatched SHA-256 fails with IntegrityMismatch.
    let bad_hash_manifest =
        WasmPluginManifest::new("signed-plugin").with_expected_sha256(wrong_hash);
    assert!(matches!(
        loader.compile_bytes_with_manifest(&bad_hash_manifest, &wasm_v1),
        Err(WasmHostError::IntegrityMismatch { .. })
    ));

    // Rejecting signature verifier fails with IntegrityMismatch.
    let rejecting_loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_signature_verifier(make_sig_verifier("ml-dsa-65", Arc::clone(&calls), false));
    assert!(matches!(
        rejecting_loader.compile_bytes_with_manifest(&manifest_v1, &wasm_v1),
        Err(WasmHostError::IntegrityMismatch { .. })
    ));

    // Loader without a signature verifier rejects signed manifests with IntegrityMismatch.
    let plain_loader = WasmPluginLoader::with_defaults().unwrap();
    assert!(matches!(
        plain_loader.compile_bytes_with_manifest(&manifest_v1, &wasm_v1),
        Err(WasmHostError::IntegrityMismatch { .. })
    ));

    // Mount v1 live, then verify reload_with_manifest rejects tampered v2 against v1's sha256 pin
    // while keeping v1 live, and succeeds when manifest has matching pin.
    let ctx = Context::new();
    let obs_v1 = WasmPluginObserver::new();
    let comp_v1 = loader
        .into_component_with_manifest(compiled_v1, &manifest_v1, Some(obs_v1.clone()))
        .unwrap();
    let fiber = ctx
        .components()
        .use_component_with(
            comp_v1.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    fiber.settle().await;
    assert_eq!(fiber.state(), FiberState::Active);
    assert_eq!(
        obs_v1
            .latest_handle()
            .unwrap()
            .decode_init_output::<RevTag>()
            .unwrap(),
        RevTag { rev: 1 }
    );

    // Attempt compile of v2 against manifest_v1 (pinned to hash_v1) -> rejected, v1 stays active!
    assert!(matches!(
        loader.compile_bytes_with_manifest(&manifest_v1, &wasm_v2),
        Err(WasmHostError::IntegrityMismatch { .. })
    ));
    assert_eq!(
        obs_v1
            .latest_handle()
            .unwrap()
            .decode_init_output::<RevTag>()
            .unwrap(),
        RevTag { rev: 1 }
    );

    // Reload with updated manifest matching v2 succeeds.
    let manifest_v2 = WasmPluginManifest::new("signed-plugin")
        .with_expected_sha256(sha256_hex(&wasm_v2))
        .with_signature(sig);
    let compiled_v2 = loader
        .compile_bytes_with_manifest(&manifest_v2, &wasm_v2)
        .unwrap();
    let obs_v2 = WasmPluginObserver::new();
    let (_comp_v2, replaced) = loader
        .reload_with_manifest(
            &ctx.components(),
            &comp_v1,
            compiled_v2,
            &manifest_v2,
            Some(obs_v2.clone()),
        )
        .unwrap();
    assert_eq!(replaced.len(), 1);
    replaced[0].settle().await;
    assert_eq!(replaced[0].state(), FiberState::Active);
    assert_eq!(
        obs_v2
            .latest_handle()
            .unwrap()
            .decode_init_output::<RevTag>()
            .unwrap(),
        RevTag { rev: 2 }
    );

    let _ = replaced[0].dispose().await;
}

#[test]
fn manifest_postcard_roundtrip_and_default_events_are_empty() {
    let manifest = WasmPluginManifest::new("roundtrip")
        .with_inject(["logger"])
        .with_allowed_events(["app:ready"])
        .with_fs_root("data/roundtrip")
        .with_expected_sha256("a".repeat(64))
        .with_limits(WasmManifestLimits {
            max_memory_bytes: Some(8 * 1024 * 1024),
            ..WasmManifestLimits::default()
        });

    let encoded = encode_postcard(&manifest).expect("postcard encode manifest");
    let decoded: WasmPluginManifest = decode_postcard(&encoded).expect("postcard decode manifest");
    assert_eq!(decoded, manifest);
    assert_eq!(
        decoded.allowed_events,
        HashSet::from(["app:ready".to_owned()])
    );

    // Default manifest denies all events.
    let default_manifest = WasmPluginManifest::default();
    assert!(default_manifest.allowed_events.is_empty());
}

#[tokio::test]
async fn guest_config_schema_roundtrips_and_inspect_guest_schema_works_with_legacy_compat() {
    use cordis_package_sdk::{ConfigFieldType, ConfigSchema};
    use cordis_package_wasm::{WasmConfigFieldType, WasmConfigSchema, WasmResourceLimits};

    // 1. Wire compatibility between cordis_package_sdk::ConfigSchema and WasmConfigSchema.
    let guest_schema = ConfigSchema::new()
        .with_field("api_key", ConfigFieldType::String, true)
        .with_field("timeout_ms", ConfigFieldType::Int, false)
        .with_field("ratio", ConfigFieldType::Float, false)
        .with_field("count", ConfigFieldType::Number, false)
        .with_field("enabled", ConfigFieldType::Bool, false)
        .with_field("hosts", ConfigFieldType::Array, false)
        .with_field("extra", ConfigFieldType::Object, false)
        .with_field("anything", ConfigFieldType::Any, false)
        .with_strict(true);

    let encoded_schema = encode_postcard(&guest_schema).expect("encode guest schema");
    let host_schema: WasmConfigSchema =
        decode_postcard(&encoded_schema).expect("decode guest schema into host WasmConfigSchema");
    host_schema
        .validate()
        .expect("decoded host schema validates");
    assert!(host_schema.strict);
    assert_eq!(host_schema.fields.len(), 8);
    assert_eq!(
        host_schema.fields["api_key"].field_type,
        WasmConfigFieldType::String
    );
    assert!(host_schema.fields["api_key"].required);
    assert_eq!(
        host_schema.fields["hosts"].field_type,
        WasmConfigFieldType::Array
    );
    assert_eq!(
        host_schema.fields["anything"].field_type,
        WasmConfigFieldType::Any
    );

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    // 2. Guest exporting valid config-schema returns Ok(Some(schema)).
    let schema_wasm = common::build_schema_plugin_wasm(&encoded_schema);
    let compiled = loader.compile_bytes("schema-valid", &schema_wasm).unwrap();
    let inspected = loader
        .inspect_guest_schema(&compiled)
        .await
        .expect("inspect valid schema")
        .expect("expected Some(schema)");
    assert_eq!(inspected, host_schema);

    // 3. Guest exporting config-schema with empty bytes returns Ok(None).
    let empty_schema_wasm = common::build_schema_plugin_wasm(&[]);
    let compiled_empty = loader
        .compile_bytes("schema-empty", &empty_schema_wasm)
        .unwrap();
    assert!(
        loader
            .inspect_guest_schema(&compiled_empty)
            .await
            .expect("empty schema should succeed")
            .is_none()
    );

    // 4. Guest exporting invalid schema returns Err.
    let bad_schema_wasm = common::build_schema_plugin_wasm(&[0xff, 0xff, 0xff]);
    let compiled_bad = loader
        .compile_bytes("schema-invalid", &bad_schema_wasm)
        .unwrap();
    assert!(loader.inspect_guest_schema(&compiled_bad).await.is_err());

    // 5. Guest exporting oversized schema bytes (> max_payload_bytes) fails with InvalidManifest.
    let small_loader = WasmPluginLoader::new(WasmResourceLimits {
        max_payload_bytes: 16,
        ..WasmResourceLimits::default()
    })
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let big_schema_wasm = common::build_schema_plugin_wasm(&encoded_schema);
    let compiled_big = small_loader
        .compile_bytes("schema-oversized", &big_schema_wasm)
        .unwrap();
    assert!(matches!(
        small_loader.inspect_guest_schema(&compiled_big).await,
        Err(WasmHostError::InvalidManifest(_))
    ));

    // 6. Legacy plugin omitting config-schema@0.1.0 returns Ok(None).
    let legacy_wasm = common::build_static_plugin_wasm(&[], &[]);
    let compiled_legacy = loader
        .compile_bytes("legacy-no-schema", &legacy_wasm)
        .unwrap();
    assert!(
        loader
            .inspect_guest_schema(&compiled_legacy)
            .await
            .expect("legacy plugin without config-schema must succeed")
            .is_none()
    );
}

#[test]
fn wasi_policy_validation_rejects_zero_stdio_limits_and_invalid_entries() {
    // Default WasmWasiPolicy is strictly deny-by-default.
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

    // Zero-byte stdio limits on WasmWasiPolicy fail with InvalidManifest.
    let bad_policies = [
        WasmWasiPolicy::bounded_logger().with_max_stdio_line_bytes(0),
        WasmWasiPolicy::bounded_logger().with_max_stdio_buffer_bytes(0),
        WasmWasiPolicy::bounded_logger()
            .with_max_stdio_line_bytes(1024)
            .with_max_stdio_buffer_bytes(512),
        WasmWasiPolicy::new().with_env("   ", "val"),
        WasmWasiPolicy::new().with_env("BAD=KEY", "val"),
        WasmWasiPolicy::new().with_env("BAD\0KEY", "val"),
        WasmWasiPolicy::new().with_env("OK_KEY", "bad\0val"),
        WasmWasiPolicy::new().with_arg("bad\0arg"),
    ];
    for policy in bad_policies {
        let manifest = WasmPluginManifest::new("bad-wasi").with_wasi(policy);
        assert!(
            matches!(manifest.validate(), Err(WasmHostError::InvalidManifest(_))),
            "expected invalid WASI policy to be rejected"
        );
    }

    // Zero-byte and inconsistent stdio limits on WasmManifestLimits fail with InvalidManifest.
    for limits in [
        WasmManifestLimits {
            max_stdio_line_bytes: Some(0),
            ..WasmManifestLimits::default()
        },
        WasmManifestLimits {
            max_stdio_buffer_bytes: Some(0),
            ..WasmManifestLimits::default()
        },
        WasmManifestLimits {
            max_stdio_line_bytes: Some(2048),
            max_stdio_buffer_bytes: Some(1024),
            ..WasmManifestLimits::default()
        },
    ] {
        let manifest = WasmPluginManifest::new("bad-stdio-limits").with_limits(limits);
        assert!(matches!(
            manifest.validate(),
            Err(WasmHostError::InvalidManifest(_))
        ));
    }

    // Postcard round-trip preserves both `wasi: None` and explicit `wasi: Some(...)`.
    let legacy_manifest = WasmPluginManifest::new("legacy-plugin").with_inject(["logger"]);
    assert!(legacy_manifest.wasi.is_none());
    let encoded_legacy = encode_postcard(&legacy_manifest).unwrap();
    let decoded_legacy: WasmPluginManifest = decode_postcard(&encoded_legacy).unwrap();
    assert_eq!(decoded_legacy, legacy_manifest);

    let full_manifest = WasmPluginManifest::new("wasi-plugin").with_wasi(
        WasmWasiPolicy::bounded_logger()
            .with_env("MODE", "prod")
            .with_arg("--strict")
            .with_wall_clock(true)
            .with_monotonic_clock(true)
            .with_max_stdio_line_bytes(512)
            .with_max_stdio_buffer_bytes(4096),
    );
    assert!(full_manifest.validate().is_ok());
    let encoded_full = encode_postcard(&full_manifest).unwrap();
    let decoded_full: WasmPluginManifest = decode_postcard(&encoded_full).unwrap();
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
        .with_monotonic_clock(true) // clamped to false by host_limits.wasi_allow_monotonic_clock
        .with_max_stdio_line_bytes(128)
        .with_max_stdio_buffer_bytes(512);

    let loader = WasmPluginLoader::new(host_limits)
        .unwrap()
        .with_wasi_policy(host_policy);

    assert!(loader.wasi_policy().allow_wall_clock);
    assert!(!loader.wasi_policy().allow_monotonic_clock);
    assert_eq!(loader.wasi_policy().max_stdio_line_bytes, Some(128));
    assert_eq!(loader.wasi_policy().max_stdio_buffer_bytes, Some(512));

    // Manifest trying to exceed every ceiling is clamped down.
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
    let resolved = loader
        .resolve_manifest_wasi_policy(&escalating_manifest)
        .unwrap();
    assert_eq!(resolved.stdio_mode, WasmWasiStdioMode::BoundedLogger);
    assert!(resolved.effective_allow_stdout());
    assert!(resolved.effective_allow_stderr());
    assert!(resolved.allow_wall_clock);
    assert!(!resolved.allow_monotonic_clock);
    assert_eq!(resolved.max_stdio_line_bytes, Some(128));
    assert_eq!(resolved.max_stdio_buffer_bytes, Some(512));
    assert_eq!(resolved.env.len(), 1);
    assert_eq!(
        resolved.env.get("ALLOWED_A").map(String::as_str),
        Some("plugin-a")
    );
    assert!(!resolved.env.contains_key("FORBIDDEN_KEY"));
    assert_eq!(
        resolved.args,
        vec!["--ok".to_owned(), "--verbose".to_owned()]
    );

    // Manifest tightening below host ceiling is respected.
    let tighter_manifest = WasmPluginManifest::new("tighter").with_wasi(
        WasmWasiPolicy::bounded_logger()
            .with_stdout(false)
            .with_stderr(true)
            .with_wall_clock(false)
            .with_max_stdio_line_bytes(64)
            .with_max_stdio_buffer_bytes(256),
    );
    let resolved_tight = loader
        .resolve_manifest_wasi_policy(&tighter_manifest)
        .unwrap();
    assert!(!resolved_tight.effective_allow_stdout());
    assert!(resolved_tight.effective_allow_stderr());
    assert!(!resolved_tight.allow_wall_clock);
    assert_eq!(resolved_tight.max_stdio_line_bytes, Some(64));
    assert_eq!(resolved_tight.max_stdio_buffer_bytes, Some(256));

    // Host policy set to Drop prevents any manifest from enabling stdio capture.
    let drop_loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_wasi_policy(WasmWasiPolicy::default());
    let wants_logs =
        WasmPluginManifest::new("wants-logs").with_wasi(WasmWasiPolicy::bounded_logger());
    let resolved_drop = drop_loader
        .resolve_manifest_wasi_policy(&wants_logs)
        .unwrap();
    assert_eq!(resolved_drop.stdio_mode, WasmWasiStdioMode::Drop);
    assert!(!resolved_drop.effective_allow_stdout());
    assert!(!resolved_drop.effective_allow_stderr());

    // Manifest omitting `wasi` inherits safe backward-compatible defaults from default loader.
    let default_loader = WasmPluginLoader::with_defaults().unwrap();
    let no_wasi_manifest = WasmPluginManifest::new("no-wasi");
    let resolved_default = default_loader
        .resolve_manifest_wasi_policy(&no_wasi_manifest)
        .unwrap();
    assert_eq!(
        resolved_default.stdio_mode,
        WasmWasiStdioMode::BoundedLogger
    );
    assert!(resolved_default.effective_allow_stdout());
    assert!(resolved_default.effective_allow_stderr());
    assert!(!resolved_default.allow_wall_clock);
    assert!(!resolved_default.allow_monotonic_clock);
    assert!(resolved_default.env.is_empty());
    assert!(resolved_default.args.is_empty());
}

fn build_wasi_probing_config_schema_plugin() -> Vec<u8> {
    let wat = r#"
(component
  (import "wasi:cli/environment@0.2.0" (instance $cli_env
    (export "get-environment" (func (result (list (tuple string string)))))
    (export "get-arguments" (func (result (list string))))
  ))
  (import "wasi:clocks/wall-clock@0.2.0" (instance $wall_clock
    (type $datetime (record (field "seconds" u64) (field "nanoseconds" u32)))
    (export "datetime" (type $datetime_t (eq $datetime)))
    (export "now" (func (result $datetime_t)))
  ))
  (import "wasi:clocks/monotonic-clock@0.2.0" (instance $mono_clock
    (export "now" (func (result u64)))
  ))

  (core module $mem_mod
    (memory (export "memory") 4)
    (global $bump (mut i32) (i32.const 65536))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))

  (alias export $cli_env "get-environment" (func $get_env))
  (alias export $cli_env "get-arguments" (func $get_args))
  (alias export $wall_clock "now" (func $wall_now))
  (alias export $mono_clock "now" (func $mono_now))

  (core func $core_get_env (canon lower (func $get_env) (memory $memory) (realloc $realloc)))
  (core func $core_get_args (canon lower (func $get_args) (memory $memory) (realloc $realloc)))
  (core func $core_wall_now (canon lower (func $wall_now) (memory $memory)))
  (core func $core_mono_now (canon lower (func $mono_now)))

  (core module $impl_mod
    (import "env" "memory" (memory 4))
    (import "env" "get_env" (func $get_env (param i32)))
    (import "env" "get_args" (func $get_args (param i32)))
    (import "env" "wall_now" (func $wall_now (param i32)))
    (import "env" "mono_now" (func $mono_now (result i64)))

    (data (i32.const 512) "wasi capabilities leaked during schema probe")

    (func (export "init") (param i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "schema") (result i32)
      (local $leaked i32)
      (call $get_env (i32.const 1024))
      (call $get_args (i32.const 1040))
      (call $wall_now (i32.const 1056))

      (local.set $leaked
        (i32.or
          (i32.or
            (i32.ne (i32.load (i32.const 1028)) (i32.const 0))
            (i32.ne (i32.load (i32.const 1044)) (i32.const 0))
          )
          (i32.or
            (i64.ne (i64.load (i32.const 1056)) (i64.const 0))
            (i64.ne (call $mono_now) (i64.const 0))
          )
        )
      )

      (if (local.get $leaked)
        (then
          ;; Return Err("wasi capabilities leaked during schema probe")
          (i32.store (i32.const 256) (i32.const 1))
          (i32.store (i32.const 260) (i32.const 512))
          (i32.store (i32.const 264) (i32.const 44))
          (return (i32.const 256))
        )
      )

      ;; Return Ok([]) when all WASI capabilities are empty/denied
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "get_env" (func $core_get_env))
      (export "get_args" (func $core_get_args))
      (export "wall_now" (func $core_wall_now))
      (export "mono_now" (func $core_mono_now))
    ))
  ))

  (type $config-field-type' (enum "string-type" "int-type" "float-type" "number-type" "bool-type" "array-type" "object-type" "any-type"))
  (export $config-field-type "config-field-type" (type $config-field-type'))
  (type $config-field-schema' (record (field "name" string) (field "field-type" $config-field-type) (field "required" bool)))
  (export $config-field-schema "config-field-schema" (type $config-field-schema'))
  (type $config-schema' (record (field "fields" (list $config-field-schema)) (field "strict" bool)))
  (export $config-schema "config-schema" (type $config-schema'))

  (func $init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory))
  )
  (func $schema (result (result (option $config-schema) (error string)))
    (canon lift (core func $impl_inst "schema") (memory $memory))
  )

  (instance $lifecycle
    (export "init" (func $init))
    (export "on-event" (func $on_event))
    (export "dispose" (func $dispose))
  )
  (instance $schema_inst
    (export "schema" (func $schema))
  )

  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle))
  (export "cordis:plugin/config-schema@0.1.0" (instance $schema_inst))
)
"#;
    common::parse_v2_component_wat(wat)
}

#[tokio::test]
async fn inspect_guest_schema_enforces_empty_wasi_policy_even_with_permissive_loader() {
    let permissive_limits = WasmResourceLimits {
        wasi_allow_stdout: true,
        wasi_allow_stderr: true,
        wasi_allow_env: true,
        wasi_allow_args: true,
        wasi_allow_wall_clock: true,
        wasi_allow_monotonic_clock: true,
        max_wasi_env_entries: 16,
        max_wasi_args: 16,
        ..WasmResourceLimits::default()
    };
    let permissive_policy = WasmWasiPolicy::bounded_logger()
        .with_env("HOST_SECRET", "top-secret")
        .with_env("API_KEY", "sk-123")
        .with_args(["--host-flag", "--debug"])
        .with_wall_clock(true)
        .with_monotonic_clock(true);

    let loader = WasmPluginLoader::new(permissive_limits)
        .expect("loader")
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_wasi_policy(permissive_policy);

    let wasm = build_wasi_probing_config_schema_plugin();
    let compiled = loader
        .compile_bytes("schema-wasi-probe", &wasm)
        .expect("compile");

    // Must return Ok(None) because the guest saw 0 env vars, 0 args, 0 wall clock, and 0 mono clock.
    let schema = loader
        .inspect_guest_schema(&compiled)
        .await
        .expect("schema probe must not leak host WASI capabilities");
    assert!(schema.is_none());
}

#[test]
fn wasi_policy_clamp_to_sorts_env_keys_deterministically_and_handles_edge_cases() {
    let ceiling_all = WasmWasiPolicy::bounded_logger();
    let ceiling_subset = WasmWasiPolicy::bounded_logger()
        .with_env("delta", "allow")
        .with_env("bravo", "allow")
        .with_env("echo", "allow")
        .with_env("alpha", "allow");

    let expected_filtered: Vec<String> = vec!["alpha".to_owned(), "bravo".to_owned()];

    for _ in 0..25 {
        let requested = WasmWasiPolicy::bounded_logger()
            .with_env("zulu", "v-z")
            .with_env("charlie", "v-c")
            .with_env("echo", "v-e")
            .with_env("alpha", "v-a")
            .with_env("delta", "v-d")
            .with_env("bravo", "v-b");

        // Empty ceiling fails closed: no env keys permitted when ceiling.env is empty.
        let clamped_all = requested.clamp_to(
            &ceiling_all,
            true,
            true,
            true,
            true,
            true,
            true,
            2,
            0,
            128,
            512,
        );
        assert!(clamped_all.env.is_empty());

        // Filtered ceiling: filters against ceiling.env first, then sorts lexicographically.
        let clamped_sub = requested.clamp_to(
            &ceiling_subset,
            true,
            true,
            true,
            true,
            true,
            true,
            2,
            0,
            128,
            512,
        );
        let mut keys_sub: Vec<String> = clamped_sub.env.keys().cloned().collect();
        keys_sub.sort();
        assert_eq!(keys_sub, expected_filtered);

        // Edge case: allow_env_ceiling = false -> empty.
        let denied = requested.clamp_to(
            &ceiling_all,
            true,
            true,
            false,
            true,
            true,
            true,
            10,
            0,
            128,
            512,
        );
        assert!(denied.env.is_empty());

        // Edge case: max_env_entries = 0 -> empty.
        let zero_cap = requested.clamp_to(
            &ceiling_all,
            true,
            true,
            true,
            true,
            true,
            true,
            0,
            0,
            128,
            512,
        );
        assert!(zero_cap.env.is_empty());

        // Edge case: all keys filtered out by ceiling.env -> empty.
        let disjoint_ceiling = WasmWasiPolicy::bounded_logger().with_env("ONLY_OTHER", "1");
        let all_filtered = requested.clamp_to(
            &disjoint_ceiling,
            true,
            true,
            true,
            true,
            true,
            true,
            10,
            0,
            128,
            512,
        );
        assert!(all_filtered.env.is_empty());
    }
}

fn escape_wat_bytes_local(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        out.push_str(&format!("\\{b:02x}"));
    }
    out
}

/// Builds a Component Model `.wasm` binary exporting `cordis:plugin/lifecycle@0.1.0` and
/// `cordis:plugin/config-schema@0.1.0` that notifies host service `"probe_svc"` on both
/// `schema()` (`method = "schema"`) and `init()` (`method = "init"`).
///
/// If `"probe_svc"."schema"` returns `Err(_)`, `schema()` propagates `Err("transient schema probe error")`
/// so tests can verify that transient probe failures never poison the `OnceLock` schema cache.
fn build_observable_schema_plugin_wasm(schema_bytes: &[u8], init_output: &[u8]) -> Vec<u8> {
    let (schema_data, schema_body) = common::encode_v2_schema_wat(schema_bytes);
    let init_hex = escape_wat_bytes_local(init_output);
    let init_len = init_output.len();
    let init_offset = 4096usize;
    let heap_start = (init_offset + init_len + 4096) & !4095;
    let pages = (heap_start / 65536) + 2;

    let wat = format!(
        r#"
(component
  (type $config-field-type' (enum "string-type" "int-type" "float-type" "number-type" "bool-type" "array-type" "object-type" "any-type"))
  (export $config-field-type "config-field-type" (type $config-field-type'))
  (type $config-field-schema' (record (field "name" string) (field "field-type" $config-field-type) (field "required" bool)))
  (export $config-field-schema "config-field-schema" (type $config-field-schema'))
  (type $config-schema' (record (field "fields" (list $config-field-schema)) (field "strict" bool)))
  (export $config-schema "config-schema" (type $config-schema'))

  (import "cordis:plugin/service@0.2.0" (instance $svc
    (export "call" (func (param "service-name" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
  ))

  (core module $mem_mod
    (memory (export "memory") {pages})
    (global $bump (mut i32) (i32.const {heap_start}))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))

  (alias export $svc "call" (func $svc_call))
  (core func $core_svc_call (canon lower (func $svc_call) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory {pages}))
    (import "env" "svc_call" (func $svc_call (param i32 i32 i32 i32 i32 i32 i32)))

    (data (i32.const 512) "probe_svc")
    (data (i32.const 544) "schema")
    (data (i32.const 576) "init")
    (data (i32.const 608) "transient schema probe error")
    {schema_data}
    (data (i32.const {init_offset}) "{init_hex}")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      ;; Notify host probe_svc.init
      (call $svc_call
        (i32.const 512) (i32.const 9)
        (i32.const 576) (i32.const 4)
        (i32.const 0) (i32.const 0)
        (i32.const 768)
      )
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const {init_offset}))
      (i32.store (i32.const 264) (i32.const {init_len}))
      (i32.const 256)
    )

    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "schema") (result i32)
      ;; Notify host probe_svc.schema
      (call $svc_call
        (i32.const 512) (i32.const 9)
        (i32.const 544) (i32.const 6)
        (i32.const 0) (i32.const 0)
        (i32.const 768)
      )
      ;; If host service returned Err (discriminant != 0), propagate Err to simulate transient failure
      (if (i32.ne (i32.load (i32.const 768)) (i32.const 0))
        (then
          (i32.store (i32.const 256) (i32.const 1))
          (i32.store (i32.const 260) (i32.const 608))
          (i32.store (i32.const 264) (i32.const 28))
          (return (i32.const 256))
        )
      )
      {schema_body}
    )
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "svc_call" (func $core_svc_call))
    ))
  ))

  (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )
  (func $lifted_schema (result (result (option $config-schema) (error string)))
    (canon lift (core func $impl_inst "schema") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle_inst))

  (instance $schema_inst
    (export "schema" (func $lifted_schema))
  )
  (export "cordis:plugin/config-schema@0.1.0" (instance $schema_inst))
)
"#
    );

    common::parse_v2_component_wat(&wat)
}

#[tokio::test]
async fn guest_config_schema_enforced_before_init_for_valid_missing_type_strict_and_empty_configs()
{
    use cordis_core::FiberSnapshot;
    use cordis_package_sdk::{ConfigFieldType, ConfigSchema};
    use cordis_spec::{ConfigObject, ConfigValue};

    let schema_calls = Arc::new(AtomicUsize::new(0));
    let init_calls = Arc::new(AtomicUsize::new(0));
    let ctx = Context::new();
    let probe_svc = {
        let schema_calls = Arc::clone(&schema_calls);
        let init_calls = Arc::clone(&init_calls);
        WasmRpcService::new("probe_svc", move |method, _payload| {
            let res = match method {
                "schema" => {
                    schema_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(Vec::new())
                }
                "init" => {
                    init_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(Vec::new())
                }
                other => Err(format!("unexpected method: {other}")),
            };
            Box::pin(async move { res })
        })
    };
    ctx.provide_named("probe_svc", Arc::new(probe_svc)).unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    // Strict schema requiring `api_key: String` and optional `retries: Int`.
    let strict_schema = ConfigSchema::new()
        .with_field("api_key", ConfigFieldType::String, true)
        .with_field("retries", ConfigFieldType::Int, false)
        .with_strict(true);
    let strict_bytes = encode_postcard(&strict_schema).unwrap();
    let strict_wasm = build_observable_schema_plugin_wasm(&strict_bytes, b"strict-ok");
    let manifest = WasmPluginManifest::new("strict-plugin").with_inject(["probe_svc"]);

    let compiled = loader
        .compile_bytes_with_manifest(&manifest, &strict_wasm)
        .unwrap();

    // 1. Valid config is accepted and invokes `init`.
    let valid_cfg = ConfigValue::Object(ConfigObject::from_entries(vec![
        (
            "api_key".to_owned(),
            ConfigValue::String("sk-123".to_owned()),
        ),
        ("retries".to_owned(), ConfigValue::Int(3)),
    ]));
    let obs = WasmPluginObserver::new();
    let comp = loader
        .into_component_with_manifest(compiled.clone(), &manifest, Some(obs.clone()))
        .unwrap();
    let fiber = ctx
        .components()
        .use_component_with(
            comp,
            Arc::new(WasmPluginConfig::from_value(&valid_cfg).unwrap()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    assert_eq!(
        obs.latest_handle().unwrap().init_output_bytes(),
        b"strict-ok"
    );
    assert_eq!(schema_calls.load(Ordering::SeqCst), 1);
    assert_eq!(init_calls.load(Ordering::SeqCst), 1);
    let _ = fiber.dispose().await;

    // 2. Missing required field is rejected BEFORE `init` runs (and hits cached schema in O(1)).
    let missing_cfg = ConfigValue::Object(ConfigObject::from_entries(vec![(
        "retries".to_owned(),
        ConfigValue::Int(2),
    )]));
    let comp_missing = loader
        .into_component_with_manifest(compiled.clone(), &manifest, None)
        .unwrap();
    let fiber_missing = ctx
        .components()
        .use_component_with(
            comp_missing,
            Arc::new(WasmPluginConfig::from_value(&missing_cfg).unwrap()),
            FiberOptions::default(),
        )
        .unwrap();
    match fiber_missing.settle().await {
        FiberSnapshot::Failed { reason } => {
            assert!(
                reason.contains("missing required config field `api_key`"),
                "unexpected failure reason: {reason}"
            );
        }
        other => panic!("expected Failed for missing required field, got {other:?}"),
    }
    assert_eq!(
        init_calls.load(Ordering::SeqCst),
        1,
        "init must not run on missing field"
    );
    assert_eq!(
        schema_calls.load(Ordering::SeqCst),
        1,
        "schema must be served from O(1) cache"
    );

    // 3. Type mismatch is rejected BEFORE `init` runs.
    let bad_type_cfg = ConfigValue::Object(ConfigObject::from_entries(vec![
        (
            "api_key".to_owned(),
            ConfigValue::String("sk-123".to_owned()),
        ),
        (
            "retries".to_owned(),
            ConfigValue::String("not-an-int".to_owned()),
        ),
    ]));
    let comp_bad_type = loader
        .into_component_with_manifest(compiled.clone(), &manifest, None)
        .unwrap();
    let fiber_bad_type = ctx
        .components()
        .use_component_with(
            comp_bad_type,
            Arc::new(WasmPluginConfig::from_value(&bad_type_cfg).unwrap()),
            FiberOptions::default(),
        )
        .unwrap();
    match fiber_bad_type.settle().await {
        FiberSnapshot::Failed { reason } => {
            assert!(
                reason.contains("config field `retries` expected int"),
                "unexpected failure reason: {reason}"
            );
        }
        other => panic!("expected Failed for type mismatch, got {other:?}"),
    }
    assert_eq!(
        init_calls.load(Ordering::SeqCst),
        1,
        "init must not run on type mismatch"
    );

    // 4. Unknown key rejected by strict schema BEFORE `init` runs.
    let unknown_key_cfg = ConfigValue::Object(ConfigObject::from_entries(vec![
        (
            "api_key".to_owned(),
            ConfigValue::String("sk-123".to_owned()),
        ),
        ("extra_key".to_owned(), ConfigValue::Bool(true)),
    ]));
    let comp_unknown = loader
        .into_component_with_manifest(compiled.clone(), &manifest, None)
        .unwrap();
    let fiber_unknown = ctx
        .components()
        .use_component_with(
            comp_unknown,
            Arc::new(WasmPluginConfig::from_value(&unknown_key_cfg).unwrap()),
            FiberOptions::default(),
        )
        .unwrap();
    match fiber_unknown.settle().await {
        FiberSnapshot::Failed { reason } => {
            assert!(
                reason.contains("unknown config field `extra_key`"),
                "unexpected failure reason: {reason}"
            );
        }
        other => panic!("expected Failed for strict unknown key, got {other:?}"),
    }
    assert_eq!(
        init_calls.load(Ordering::SeqCst),
        1,
        "init must not run on strict unknown key"
    );

    // 5. Empty config_bytes fails when schema has a required field.
    let comp_empty_fail = loader
        .into_component_with_manifest(compiled.clone(), &manifest, None)
        .unwrap();
    let fiber_empty_fail = ctx
        .components()
        .use_component_with(
            comp_empty_fail,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    match fiber_empty_fail.settle().await {
        FiberSnapshot::Failed { reason } => {
            assert!(
                reason.contains("missing required config field `api_key`"),
                "unexpected failure reason: {reason}"
            );
        }
        other => panic!("expected Failed for empty config with required field, got {other:?}"),
    }
    assert_eq!(init_calls.load(Ordering::SeqCst), 1);

    // 6. Empty config_bytes passes when guest schema has no required fields.
    let optional_schema = ConfigSchema::new()
        .with_field("retries", ConfigFieldType::Int, false)
        .with_strict(false);
    let optional_bytes = encode_postcard(&optional_schema).unwrap();
    let optional_wasm = build_observable_schema_plugin_wasm(&optional_bytes, b"optional-ok");
    let optional_manifest = WasmPluginManifest::new("optional-plugin").with_inject(["probe_svc"]);
    let compiled_optional = loader
        .compile_bytes_with_manifest(&optional_manifest, &optional_wasm)
        .unwrap();
    let obs_opt = WasmPluginObserver::new();
    let comp_opt = loader
        .into_component_with_manifest(compiled_optional, &optional_manifest, Some(obs_opt.clone()))
        .unwrap();
    let fiber_opt = ctx
        .components()
        .use_component_with(
            comp_opt,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber_opt.settle().await, FiberSnapshot::Active);
    assert_eq!(
        obs_opt.latest_handle().unwrap().init_output_bytes(),
        b"optional-ok"
    );
    assert_eq!(init_calls.load(Ordering::SeqCst), 2);
    let _ = fiber_opt.dispose().await;
}

#[tokio::test]
async fn guest_config_schema_caches_in_o1_and_does_not_poison_on_transient_or_invalid_errors() {
    use cordis_core::FiberSnapshot;
    use cordis_package_sdk::{ConfigFieldType, ConfigSchema};
    use cordis_spec::{ConfigObject, ConfigValue};

    let schema_calls = Arc::new(AtomicUsize::new(0));
    let init_calls = Arc::new(AtomicUsize::new(0));
    let fail_first_probe = Arc::new(std::sync::atomic::AtomicBool::new(true));

    let ctx = Context::new();
    let probe_svc = {
        let schema_calls = Arc::clone(&schema_calls);
        let init_calls = Arc::clone(&init_calls);
        let fail_first_probe = Arc::clone(&fail_first_probe);
        WasmRpcService::new("probe_svc", move |method, _payload| {
            let res = match method {
                "schema" => {
                    schema_calls.fetch_add(1, Ordering::SeqCst);
                    if fail_first_probe.swap(false, Ordering::AcqRel) {
                        Err("transient backend outage".to_owned())
                    } else {
                        Ok(Vec::new())
                    }
                }
                "init" => {
                    init_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(Vec::new())
                }
                other => Err(format!("unexpected method: {other}")),
            };
            Box::pin(async move { res })
        })
    };
    ctx.provide_named("probe_svc", Arc::new(probe_svc)).unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let schema = ConfigSchema::new().with_field("token", ConfigFieldType::String, true);
    let schema_bytes = encode_postcard(&schema).unwrap();
    let wasm = build_observable_schema_plugin_wasm(&schema_bytes, b"cached-ok");
    let manifest = WasmPluginManifest::new("cached-plugin").with_inject(["probe_svc"]);

    let compiled_first = loader
        .compile_bytes_with_manifest(&manifest, &wasm)
        .unwrap();
    let valid_cfg = ConfigValue::Object(ConfigObject::from_entries(vec![(
        "token".to_owned(),
        ConfigValue::String("abc".to_owned()),
    )]));

    // 1. Transient error during first schema() probe fails mount WITHOUT poisoning OnceLock.
    let comp_fail = loader
        .into_component_with_manifest(compiled_first.clone(), &manifest, None)
        .unwrap();
    let fiber_fail = ctx
        .components()
        .use_component_with(
            comp_fail,
            Arc::new(WasmPluginConfig::from_value(&valid_cfg).unwrap()),
            FiberOptions::default(),
        )
        .unwrap();
    assert!(matches!(
        fiber_fail.settle().await,
        FiberSnapshot::Failed { .. }
    ));
    assert_eq!(schema_calls.load(Ordering::SeqCst), 1);
    assert_eq!(init_calls.load(Ordering::SeqCst), 0);

    // 2. Second mount retries schema() probe, succeeds, and populates the shared OnceLock.
    let comp_ok1 = loader
        .into_component_with_manifest(compiled_first.clone(), &manifest, None)
        .unwrap();
    let fiber_ok1 = ctx
        .components()
        .use_component_with(
            comp_ok1,
            Arc::new(WasmPluginConfig::from_value(&valid_cfg).unwrap()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber_ok1.settle().await, FiberSnapshot::Active);
    assert_eq!(schema_calls.load(Ordering::SeqCst), 2);
    assert_eq!(init_calls.load(Ordering::SeqCst), 1);

    // 3. Re-compiling identical bytes hits ComponentLruCache by Blake3Hash and shares the
    // populated OnceLock cell; neither mounting nor inspect_guest_schema probes WASM again.
    let compiled_second = loader
        .compile_bytes_with_manifest(&manifest, &wasm)
        .unwrap();
    assert!(compiled_first.same_pre(&compiled_second));
    let comp_ok2 = loader
        .into_component_with_manifest(compiled_second.clone(), &manifest, None)
        .unwrap();
    let fiber_ok2 = ctx
        .components()
        .use_component_with(
            comp_ok2,
            Arc::new(WasmPluginConfig::from_value(&valid_cfg).unwrap()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber_ok2.settle().await, FiberSnapshot::Active);
    assert_eq!(
        schema_calls.load(Ordering::SeqCst),
        2,
        "second mount must reuse cached guest schema in O(1)"
    );
    assert_eq!(init_calls.load(Ordering::SeqCst), 2);

    let inspected = loader
        .inspect_guest_schema(&compiled_second)
        .await
        .expect("cached inspect_guest_schema must succeed in O(1)")
        .expect("expected cached schema");
    assert!(inspected.fields.contains_key("token"));
    assert_eq!(
        schema_calls.load(Ordering::SeqCst),
        2,
        "inspect_guest_schema must hit O(1) cache without re-instantiating"
    );

    let _ = fiber_ok1.dispose().await;
    let _ = fiber_ok2.dispose().await;

    // 4. Invalid schema fails repeatedly without poisoning OnceLock.
    let bad_wasm = common::build_schema_plugin_wasm(&[0xff, 0xff, 0xff]);
    let compiled_bad = loader.compile_bytes("bad-schema", &bad_wasm).unwrap();
    assert!(loader.inspect_guest_schema(&compiled_bad).await.is_err());
    assert!(loader.inspect_guest_schema(&compiled_bad).await.is_err());
}

#[tokio::test]
async fn guest_config_schema_updates_on_hot_reload_and_preserves_legacy_plugins() {
    use cordis_core::FiberSnapshot;
    use cordis_package_sdk::{ConfigFieldType, ConfigSchema};
    use cordis_spec::{ConfigObject, ConfigValue};

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let ctx = Context::new();

    // 1. Hot-reload schema update: v1 requires only `api_key`, v2 adds required `region`.
    let schema_v1 = ConfigSchema::new().with_field("api_key", ConfigFieldType::String, true);
    let schema_v2 = ConfigSchema::new()
        .with_field("api_key", ConfigFieldType::String, true)
        .with_field("region", ConfigFieldType::String, true);

    let wasm_v1 = common::build_schema_plugin_wasm(&encode_postcard(&schema_v1).unwrap());
    let wasm_v2 = common::build_schema_plugin_wasm(&encode_postcard(&schema_v2).unwrap());

    let manifest = WasmPluginManifest::new("reloadable-schema");
    let compiled_v1 = loader
        .compile_bytes_with_manifest(&manifest, &wasm_v1)
        .unwrap();
    let comp_v1 = loader
        .into_component_with_manifest(compiled_v1, &manifest, None)
        .unwrap();

    let cfg_v1 = ConfigValue::Object(ConfigObject::from_entries(vec![(
        "api_key".to_owned(),
        ConfigValue::String("k1".to_owned()),
    )]));
    let fiber = ctx
        .components()
        .use_component_with(
            comp_v1.clone(),
            Arc::new(WasmPluginConfig::from_value(&cfg_v1).unwrap()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    // Hot-reload to v2 (different Blake3Hash, stricter schema) rejects the v1 config missing `region`.
    let compiled_v2 = loader
        .compile_bytes_with_manifest(&manifest, &wasm_v2)
        .unwrap();
    let (_comp_v2, replaced) = loader
        .reload_with_manifest(
            &ctx.components(),
            &comp_v1,
            compiled_v2.clone(),
            &manifest,
            None,
        )
        .unwrap();
    assert_eq!(replaced.len(), 1);
    match replaced[0].settle().await {
        FiberSnapshot::Failed { reason } => {
            assert!(
                reason.contains("missing required config field `region`"),
                "unexpected reload failure reason: {reason}"
            );
        }
        other => panic!("expected Failed when v2 guest schema adds required field, got {other:?}"),
    }
    let _ = replaced[0].dispose().await;

    // Mounting v2 with both `api_key` and `region` succeeds.
    let cfg_v2 = ConfigValue::Object(ConfigObject::from_entries(vec![
        ("api_key".to_owned(), ConfigValue::String("k1".to_owned())),
        (
            "region".to_owned(),
            ConfigValue::String("us-east".to_owned()),
        ),
    ]));
    let comp_v2_mount = loader
        .into_component_with_manifest(compiled_v2, &manifest, None)
        .unwrap();
    let fiber_v2 = ctx
        .components()
        .use_component_with(
            comp_v2_mount,
            Arc::new(WasmPluginConfig::from_value(&cfg_v2).unwrap()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber_v2.settle().await, FiberSnapshot::Active);
    let _ = fiber_v2.dispose().await;

    // 2. Legacy plugin omitting `config-schema` continues accepting arbitrary postcard structs.
    let legacy_wasm =
        common::build_static_plugin_wasm(&encode_postcard(&RevTag { rev: 7 }).unwrap(), &[]);
    let compiled_legacy = loader.compile_bytes("legacy-plugin", &legacy_wasm).unwrap();
    let obs_legacy = WasmPluginObserver::new();
    let comp_legacy = loader.into_component_with_observer(
        compiled_legacy,
        cordis_core::Inject::default(),
        Some(obs_legacy.clone()),
    );
    let fiber_legacy = ctx
        .components()
        .use_component_with(
            comp_legacy,
            Arc::new(WasmPluginConfig::from_value(&RevTag { rev: 99 }).unwrap()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber_legacy.settle().await, FiberSnapshot::Active);
    assert_eq!(
        obs_legacy
            .latest_handle()
            .unwrap()
            .decode_init_output::<RevTag>()
            .unwrap(),
        RevTag { rev: 7 }
    );
    let _ = fiber_legacy.dispose().await;

    // 3. Plugin exporting `config-schema` with empty bytes also skips validation for arbitrary structs.
    let empty_schema_wasm = common::build_schema_plugin_wasm(&[]);
    let compiled_empty_schema = loader
        .compile_bytes("empty-schema-plugin", &empty_schema_wasm)
        .unwrap();
    let comp_empty_schema =
        loader.into_component(compiled_empty_schema, cordis_core::Inject::default());
    let fiber_empty_schema = ctx
        .components()
        .use_component_with(
            comp_empty_schema,
            Arc::new(WasmPluginConfig::from_value(&RevTag { rev: 123 }).unwrap()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber_empty_schema.settle().await, FiberSnapshot::Active);
    let _ = fiber_empty_schema.dispose().await;
}

#[test]
fn validate_config_entries_covers_empty_root_types_strict_and_duplicates() {
    use cordis_package_wasm::{
        WasmConfigEntry, WasmConfigField, WasmConfigFieldType, WasmConfigSchema, WasmConfigValue,
    };

    let optional_schema = WasmConfigSchema::new()
        .with_field("name", WasmConfigFieldType::String, false)
        .with_field("count", WasmConfigFieldType::Int, false)
        .with_field("ratio", WasmConfigFieldType::Float, false)
        .with_field("amount", WasmConfigFieldType::Number, false)
        .with_field("enabled", WasmConfigFieldType::Bool, false)
        .with_field("tags", WasmConfigFieldType::Array, false)
        .with_field("meta", WasmConfigFieldType::Object, false)
        .with_field("extra", WasmConfigFieldType::Any, false);

    // Empty entries and single empty-key Null pass when no fields are required.
    optional_schema
        .validate_config_entries("opt-plugin", &[])
        .expect("empty entries pass optional schema");
    optional_schema
        .validate_config_entries(
            "opt-plugin",
            &[WasmConfigEntry::scalar("", WasmConfigValue::Null)],
        )
        .expect("null root passes optional schema");

    // All valid typed values pass.
    optional_schema
        .validate_config_entries(
            "opt-plugin",
            &[
                WasmConfigEntry::scalar("name", WasmConfigValue::String("cordis".to_owned())),
                WasmConfigEntry::scalar("count", WasmConfigValue::Int(42)),
                WasmConfigEntry::scalar("ratio", WasmConfigValue::Int(2)),
                WasmConfigEntry::scalar("amount", WasmConfigValue::Float(1.5)),
                WasmConfigEntry::scalar("enabled", WasmConfigValue::Bool(true)),
                WasmConfigEntry::scalar("tags", WasmConfigValue::Array(Vec::new())),
                WasmConfigEntry::scalar(
                    "meta",
                    WasmConfigValue::Object(vec![WasmConfigField {
                        key: "k".to_owned(),
                        node: 0,
                    }]),
                ),
                WasmConfigEntry::scalar("extra", WasmConfigValue::Null),
                WasmConfigEntry::scalar("undeclared", WasmConfigValue::Bool(false)),
            ],
        )
        .expect("valid entries pass non-strict schema");

    // Non-object root (non-Null with empty key) fails.
    let err = optional_schema
        .validate_config_entries(
            "opt-plugin",
            &[WasmConfigEntry::scalar(
                "",
                WasmConfigValue::String("scalar-root".to_owned()),
            )],
        )
        .unwrap_err();
    assert!(
        err.to_string().contains("config must be an object"),
        "expected non-object error, got: {err}"
    );

    // Multi-entry slice with an empty key fails.
    let err = optional_schema
        .validate_config_entries(
            "opt-plugin",
            &[
                WasmConfigEntry::scalar("name", WasmConfigValue::String("ok".to_owned())),
                WasmConfigEntry::scalar("", WasmConfigValue::Int(1)),
            ],
        )
        .unwrap_err();
    assert!(
        err.to_string().contains("config must be an object"),
        "expected empty-key error in multi-entry slice, got: {err}"
    );

    // Duplicate keys fail consistently.
    let err = optional_schema
        .validate_config_entries(
            "opt-plugin",
            &[
                WasmConfigEntry::scalar("name", WasmConfigValue::String("a".to_owned())),
                WasmConfigEntry::scalar("name", WasmConfigValue::String("b".to_owned())),
            ],
        )
        .unwrap_err();
    assert!(
        err.to_string().contains("duplicate config field `name`"),
        "expected duplicate key error, got: {err}"
    );

    // Strict schema with required field checks missing, null, mistyped, and unknown keys.
    let strict_schema = WasmConfigSchema::new()
        .with_strict(true)
        .with_field("api_key", WasmConfigFieldType::String, true)
        .with_field("retries", WasmConfigFieldType::Int, false);

    assert!(
        strict_schema
            .validate_config_entries("strict-plugin", &[])
            .is_err(),
        "empty entries must fail when required field is missing"
    );
    assert!(
        strict_schema
            .validate_config_entries(
                "strict-plugin",
                &[WasmConfigEntry::scalar("", WasmConfigValue::Null)],
            )
            .is_err(),
        "null root must fail when required field is missing"
    );
    assert!(
        strict_schema
            .validate_config_entries(
                "strict-plugin",
                &[WasmConfigEntry::scalar("api_key", WasmConfigValue::Null)],
            )
            .is_err(),
        "null required field must fail"
    );
    assert!(
        strict_schema
            .validate_config_entries(
                "strict-plugin",
                &[
                    WasmConfigEntry::scalar("api_key", WasmConfigValue::String("ok".to_owned())),
                    WasmConfigEntry::scalar("retries", WasmConfigValue::Float(1.5)),
                ],
            )
            .is_err(),
        "float for int field must fail"
    );
    assert!(
        strict_schema
            .validate_config_entries(
                "strict-plugin",
                &[
                    WasmConfigEntry::scalar("api_key", WasmConfigValue::String("ok".to_owned())),
                    WasmConfigEntry::scalar("unknown", WasmConfigValue::Bool(true)),
                ],
            )
            .is_err(),
        "unknown field must fail in strict mode"
    );
    strict_schema
        .validate_config_entries(
            "strict-plugin",
            &[
                WasmConfigEntry::scalar("api_key", WasmConfigValue::String("ok".to_owned())),
                WasmConfigEntry::scalar("retries", WasmConfigValue::Null),
            ],
        )
        .expect("optional null field passes strict schema");
}

#[test]
fn shared_sidecar_manifest_discovery_precedence_and_error_handling() {
    use cordis_package_wasm::{find_wasm_sidecar_manifest, load_wasm_sidecar_manifest};

    let temp = TempDir::new("sidecar-helper");
    let wasm_path = temp.path.join("demo.wasm");
    std::fs::write(&wasm_path, b"\0asm\x0d\x00\x01\x00").unwrap();

    // No sidecar -> None.
    assert!(find_wasm_sidecar_manifest(&wasm_path).is_none());
    assert!(load_wasm_sidecar_manifest(&wasm_path).unwrap().is_none());

    // `.manifest.postcard` discovered when `.wasm.postcard` is absent.
    let alt_path = temp.path.join("demo.manifest.postcard");
    let alt_manifest = WasmPluginManifest::new("from-alt").with_allowed_events(["evt.alt"]);
    std::fs::write(&alt_path, encode_postcard(&alt_manifest).unwrap()).unwrap();
    assert_eq!(
        find_wasm_sidecar_manifest(&wasm_path),
        Some(alt_path.clone())
    );
    let (loaded_path, loaded) = load_wasm_sidecar_manifest(&wasm_path).unwrap().unwrap();
    assert_eq!(loaded_path, alt_path);
    assert_eq!(loaded.name, "from-alt");

    // `.wasm.postcard` takes precedence over `.manifest.postcard`.
    let direct_path = temp.path.join("demo.wasm.postcard");
    let direct_manifest =
        WasmPluginManifest::new("from-direct").with_allowed_events(["evt.direct"]);
    std::fs::write(&direct_path, encode_postcard(&direct_manifest).unwrap()).unwrap();
    assert_eq!(
        find_wasm_sidecar_manifest(&wasm_path),
        Some(direct_path.clone())
    );
    let (loaded_path, loaded) = load_wasm_sidecar_manifest(&wasm_path).unwrap().unwrap();
    assert_eq!(loaded_path, direct_path);
    assert_eq!(loaded.name, "from-direct");

    // Malformed postcard fails with InvalidManifest.
    std::fs::write(&direct_path, b"not-valid-postcard-bytes").unwrap();
    assert!(matches!(
        load_wasm_sidecar_manifest(&wasm_path),
        Err(WasmHostError::InvalidManifest(_))
    ));

    // Semantically invalid manifest (zero limit) fails with InvalidManifest.
    let bad_manifest = WasmPluginManifest::new("bad-limit").with_limits(WasmManifestLimits {
        max_memory_bytes: Some(0),
        ..WasmManifestLimits::default()
    });
    std::fs::write(&direct_path, encode_postcard(&bad_manifest).unwrap()).unwrap();
    assert!(matches!(
        load_wasm_sidecar_manifest(&wasm_path),
        Err(WasmHostError::InvalidManifest(_))
    ));
}

#[tokio::test]
async fn direct_embedder_into_component_with_manifest_enforces_config_schema() {
    use cordis_core::FiberSnapshot;
    use cordis_package_wasm::{WasmConfigFieldType, WasmConfigSchema};
    use cordis_spec::ConfigValue;

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let wasm =
        common::build_static_plugin_wasm(&encode_postcard(&RevTag { rev: 42 }).unwrap(), &[]);
    let compiled = loader.compile_bytes("direct-schema", &wasm).unwrap();

    let manifest = WasmPluginManifest::new("direct-schema").with_config_schema(
        WasmConfigSchema::new()
            .with_strict(true)
            .with_field("token", WasmConfigFieldType::String, true)
            .with_field("retries", WasmConfigFieldType::Int, false),
    );

    let ctx = Context::new();

    // Missing required field fails fast.
    let comp_missing = loader
        .into_component_with_manifest(compiled.clone(), &manifest, None)
        .unwrap();
    let fiber_missing = ctx
        .components()
        .use_component_with(
            comp_missing,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_ne!(
        fiber_missing.settle().await,
        FiberSnapshot::Active,
        "missing required field must fail manifest config_schema"
    );

    // Unknown strict field fails fast.
    let comp_unknown = loader
        .into_component_with_manifest(compiled.clone(), &manifest, None)
        .unwrap();
    let unknown_cfg = ConfigValue::object(vec![
        ("token".to_owned(), ConfigValue::String("abc".to_owned())),
        ("extra".to_owned(), ConfigValue::Bool(true)),
    ]);
    let fiber_unknown = ctx
        .components()
        .use_component_with(
            comp_unknown,
            Arc::new(WasmPluginConfig::from_value(&unknown_cfg).unwrap()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_ne!(
        fiber_unknown.settle().await,
        FiberSnapshot::Active,
        "unknown field must fail strict manifest config_schema"
    );

    // Valid config passes and activates cleanly.
    let observer = WasmPluginObserver::new();
    let comp_ok = loader
        .into_component_with_manifest(compiled, &manifest, Some(observer.clone()))
        .unwrap();
    let ok_cfg = ConfigValue::object(vec![
        ("token".to_owned(), ConfigValue::String("abc".to_owned())),
        ("retries".to_owned(), ConfigValue::Int(3)),
    ]);
    let fiber_ok = ctx
        .components()
        .use_component_with(
            comp_ok,
            Arc::new(WasmPluginConfig::from_value(&ok_cfg).unwrap()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber_ok.settle().await, FiberSnapshot::Active);
    assert_eq!(
        observer
            .latest_handle()
            .unwrap()
            .decode_init_output::<RevTag>()
            .unwrap(),
        RevTag { rev: 42 }
    );
    let _ = fiber_ok.dispose().await;
}
