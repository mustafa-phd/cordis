//! Security & isolation hardening tests for `cordis-package-wasm`:
//!
//! - A1: Strict in-memory `compile_bytes_with_manifest(_async)` rejects unsigned manifests,
//!   while file-based manifest compilation verifies bound `.wasm.sig` sidecars or inline
//!   manifest-bound ML-DSA-65 signatures.
//! - A2: `WasmWasiPolicy::clamp_to` fails closed when `ceiling.env` or `ceiling.args` is empty,
//!   and enforces per-entry (`4096`) and total (`65536`) byte caps.
//! - A3: Bounded module file reads open with `O_NOFOLLOW` (Unix) and verify `is_file()` on the
//!   opened handle before reading.
//! - B1: Guest return sizes are bounded by `limits.max_payload_bytes` on `call_event` and
//!   `call_http_request`.
//! - B2: `PluginResourceRegistry` closes before guest `dispose` runs and drains afterward so
//!   `events.subscribe` during `dispose` is rejected and zero hooks leak.
//! - B3: Package manager bridge (`get`, `list`, `resolve`) returns confined workspace-relative
//!   paths and never leaks host `realpath` prefixes.

mod common;

use cordis_core::integrity::{MlDsa65Keypair, blake3_hash};
use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject};
use cordis_package_wasm::signature::{WasmSignatureEnvelope, sign_manifest_ml_dsa_65_signature};
use cordis_package_wasm::{
    HttpRequestEnvelope, WasmHostError, WasmPluginConfig, WasmPluginLoader, WasmPluginManifest,
    WasmPluginObserver, WasmResourceLimits, WasmTrustPolicy, WasmTrustStore, WasmWasiPolicy,
};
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
    let dir = std::env::temp_dir().join(format!("cordis-wasm-sec-a1-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let wasm_path = dir.join("plugin.wasm");
    let sig_path = WasmSignatureEnvelope::sidecar_path_for(&wasm_path);
    let wasm_bytes = common::build_static_plugin_wasm(b"ok", b"pong");
    let digest = blake3_hash(&wasm_bytes);
    std::fs::write(&wasm_path, &wasm_bytes).unwrap();

    let kp = MlDsa65Keypair::generate().unwrap();
    let mut trust_store = WasmTrustStore::new();
    let expected_key_id = trust_store.insert(kp.public_key().clone());

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_store(trust_store);
    assert_eq!(loader.trust_policy(), WasmTrustPolicy::Strict);

    let unsigned_manifest = WasmPluginManifest::new("plugin").with_allowed_events(["evt:a"]);

    // In-memory manifest compilation has no sidecar path and MUST reject unsigned manifests.
    assert!(matches!(
        loader.compile_bytes_with_manifest(&unsigned_manifest, &wasm_bytes),
        Err(WasmHostError::UnsignedPluginRejected { .. })
    ));
    assert!(matches!(
        loader
            .compile_bytes_with_manifest_async(&unsigned_manifest, wasm_bytes.clone())
            .await,
        Err(WasmHostError::UnsignedPluginRejected { .. })
    ));

    // File-based manifest compilation verifies the detached `.wasm.sig` sidecar.
    assert!(matches!(
        loader.compile_file_with_manifest(&wasm_path, &unsigned_manifest),
        Err(WasmHostError::MissingSignature { .. })
    ));

    let detached =
        WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_bytes, Some("plugin".to_owned()))
            .unwrap();
    std::fs::write(&sig_path, detached.to_postcard().unwrap()).unwrap();

    let sidecar_sync = loader
        .compile_file_with_manifest(&wasm_path, &unsigned_manifest)
        .expect("bound detached sidecar must succeed sync");
    assert_eq!(sidecar_sync.digest(), digest);
    assert_eq!(sidecar_sync.signer_key_id(), Some(expected_key_id));

    let sidecar_async = loader
        .compile_file_with_manifest_if_changed_async(&wasm_path, &unsigned_manifest, None)
        .await
        .expect("bound detached sidecar must succeed async")
        .expect("forced compile must return Some");
    assert_eq!(sidecar_async.digest(), digest);
    assert_eq!(sidecar_async.signer_key_id(), Some(expected_key_id));

    // Manifest-bound ML-DSA-65 signature succeeds across all entrypoints without a sidecar.
    std::fs::remove_file(&sig_path).unwrap();
    let manifest_sig =
        sign_manifest_ml_dsa_65_signature(kp.secret_key(), &wasm_bytes, &unsigned_manifest)
            .unwrap();
    let signed_manifest = unsigned_manifest.clone().with_signature(manifest_sig);

    let compiled_sync = loader
        .compile_file_with_manifest(&wasm_path, &signed_manifest)
        .expect("manifest-bound signature must succeed sync");
    assert_eq!(compiled_sync.digest(), digest);
    assert_eq!(compiled_sync.signer_key_id(), Some(expected_key_id));

    let compiled_async = loader
        .compile_file_with_manifest_if_changed_async(&wasm_path, &signed_manifest, None)
        .await
        .expect("manifest-bound signature must succeed async")
        .expect("forced compile must return Some");
    assert_eq!(compiled_async.digest(), digest);

    // Escalating capabilities on a signed manifest invalidates the signature.
    let tampered_manifest = signed_manifest.with_allowed_events(["evt:a", "evt:escalated"]);
    assert!(matches!(
        loader.compile_file_with_manifest(&wasm_path, &tampered_manifest),
        Err(WasmHostError::IntegrityMismatch { .. })
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// A2: WasmWasiPolicy::clamp_to fail-closed empty ceilings & byte caps
// ---------------------------------------------------------------------------

#[test]
fn a2_wasi_policy_clamp_to_fails_closed_on_empty_ceiling_and_enforces_byte_caps() {
    let empty_ceiling = WasmWasiPolicy::bounded_logger();
    let requested = WasmWasiPolicy::bounded_logger()
        .with_env("SECRET", "leaked")
        .with_args(["--flag", "val"]);

    let clamped = requested.clamp_to(
        &empty_ceiling,
        true,
        true,
        true,
        true,
        true,
        true,
        64,
        64,
        1024,
        4096,
    );
    assert!(clamped.env.is_empty(), "empty ceiling.env must fail closed");
    assert!(
        clamped.args.is_empty(),
        "empty ceiling.args must fail closed"
    );

    // Per-entry byte cap (4096) and total byte cap (65536) for env.
    let mut env_ceiling = WasmWasiPolicy::bounded_logger();
    let mut env_req = WasmWasiPolicy::bounded_logger();
    let oversized_val = "x".repeat(MAX_WASI_ENV_ENTRY_BYTES + 1);
    env_ceiling = env_ceiling.with_env("TOO_BIG", "allow");
    env_req = env_req.with_env("TOO_BIG", oversized_val);

    // Add 30 valid 3000-byte entries (total 90,000 > MAX_WASI_TOTAL_ENV_BYTES = 65536).
    let chunk_val = "v".repeat(3000);
    for i in 0..30 {
        let key = format!("K{i:02}");
        env_ceiling = env_ceiling.with_env(key.clone(), "allow");
        env_req = env_req.with_env(key, chunk_val.clone());
    }

    let clamped_env = env_req.clamp_to(
        &env_ceiling,
        true,
        true,
        true,
        true,
        true,
        true,
        100,
        100,
        1024,
        4096,
    );
    assert!(
        !clamped_env.env.contains_key("TOO_BIG"),
        "env entry exceeding MAX_WASI_ENV_ENTRY_BYTES must be dropped"
    );
    let total_env_bytes: usize = clamped_env.env.iter().map(|(k, v)| k.len() + v.len()).sum();
    assert!(
        total_env_bytes <= MAX_WASI_TOTAL_ENV_BYTES,
        "total env bytes {total_env_bytes} must not exceed {MAX_WASI_TOTAL_ENV_BYTES}"
    );
    assert!(
        !clamped_env.env.is_empty(),
        "valid env entries within budget must be retained"
    );

    // Per-entry byte cap (4096) and total byte cap (65536) for args.
    let oversized_arg = "a".repeat(MAX_WASI_ARG_BYTES + 1);
    let valid_arg = "b".repeat(3000);
    let mut args_vec = vec![oversized_arg.clone()];
    for _ in 0..30 {
        args_vec.push(valid_arg.clone());
    }
    let args_ceiling = WasmWasiPolicy::bounded_logger().with_args(args_vec.clone());
    let args_req = WasmWasiPolicy::bounded_logger().with_args(args_vec);

    let clamped_args = args_req.clamp_to(
        &args_ceiling,
        true,
        true,
        true,
        true,
        true,
        true,
        100,
        100,
        1024,
        4096,
    );
    assert!(
        clamped_args
            .args
            .iter()
            .all(|a| a.len() <= MAX_WASI_ARG_BYTES),
        "no arg may exceed MAX_WASI_ARG_BYTES"
    );
    let total_args_bytes: usize = clamped_args.args.iter().map(String::len).sum();
    assert!(
        total_args_bytes <= MAX_WASI_TOTAL_ARGS_BYTES,
        "total args bytes {total_args_bytes} must not exceed {MAX_WASI_TOTAL_ARGS_BYTES}"
    );
    assert!(
        !clamped_args.args.is_empty(),
        "valid args within budget must be retained"
    );
}

// ---------------------------------------------------------------------------
// A3: Bounded module reads reject symlinks (O_NOFOLLOW) and non-regular files
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a3_module_reads_reject_symlinks_and_non_regular_files() {
    let dir = std::env::temp_dir().join(format!("cordis-wasm-sec-a3-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let real_wasm = dir.join("real.wasm");
    std::fs::write(&real_wasm, common::build_static_plugin_wasm(b"ok", b"ok")).unwrap();

    let dir_as_wasm = dir.join("dir_fake.wasm");
    std::fs::create_dir_all(&dir_as_wasm).unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_module_root(&dir);

    // Regular file succeeds.
    loader
        .compile_file(&real_wasm)
        .expect("regular .wasm file must compile");

    // Directory masquerading as .wasm is rejected (not a regular file).
    assert!(
        loader.compile_file(&dir_as_wasm).is_err(),
        "directory must be rejected by sync compile_file"
    );
    assert!(
        loader.compile_file_async(&dir_as_wasm).await.is_err(),
        "directory must be rejected by async compile_file_async"
    );

    // On Unix, symlink to a valid in-root .wasm file is rejected by O_NOFOLLOW.
    #[cfg(unix)]
    {
        let link_wasm = dir.join("symlink.wasm");
        std::os::unix::fs::symlink(&real_wasm, &link_wasm).unwrap();
        assert!(
            loader.compile_file(&link_wasm).is_err(),
            "symlinked .wasm must be rejected by O_NOFOLLOW (sync)"
        );
        assert!(
            loader.compile_file_async(&link_wasm).await.is_err(),
            "symlinked .wasm must be rejected by O_NOFOLLOW (async)"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// B1: Guest return paths enforce limits.max_payload_bytes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn b1_guest_return_paths_enforce_max_payload_bytes() {
    let limits = WasmResourceLimits {
        max_payload_bytes: 64,
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    // 1. on-event returning 128 bytes (> 64 byte limit) -> PayloadTooLarge.
    let big_event_reply = vec![0x42u8; 128];
    let wasm = common::build_static_plugin_wasm(b"init", &big_event_reply);
    let compiled = loader.compile_bytes("big-return", &wasm).unwrap();
    let observer = WasmPluginObserver::new();
    let comp =
        loader.into_component_with_observer(compiled, Inject::default(), Some(observer.clone()));

    let ctx = Context::new();
    let fiber = ctx
        .components()
        .use_component_with(
            comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let handle = observer.latest_handle().unwrap();
    let err = handle
        .call_event("test:big", Vec::new())
        .await
        .expect_err("oversized on-event return must be rejected");
    let inner_err = match &err {
        WasmHostError::Plugin { source, .. } => source.as_ref(),
        other => other,
    };
    assert!(
        matches!(
            inner_err,
            WasmHostError::PayloadTooLarge {
                actual_bytes: 128,
                max_bytes: 64
            }
        ),
        "expected PayloadTooLarge(128 > 64), got: {err:?}"
    );
    fiber.dispose().await.unwrap();

    // 2. v0.2.0 on-http-request returning body + headers > max_payload_bytes -> PayloadTooLarge.
    if let Some(v2_path) = common::compiled_e2e_guest_v2_wasm() {
        let v2_bytes = std::fs::read(&v2_path).unwrap();
        let v2_compiled = loader.compile_bytes("v2-http-big", &v2_bytes).unwrap();
        let v2_obs = WasmPluginObserver::new();
        let v2_comp = loader.into_component_with_observer(
            v2_compiled,
            Inject::default(),
            Some(v2_obs.clone()),
        );
        let v2_fiber = ctx
            .components()
            .use_component_with(
                v2_comp,
                Arc::new(WasmPluginConfig::empty()),
                FiberOptions::default(),
            )
            .unwrap();
        assert_eq!(v2_fiber.settle().await, FiberSnapshot::Active);

        let v2_handle = v2_obs.latest_handle().unwrap();
        let req = HttpRequestEnvelope {
            method: "POST".to_owned(),
            url: "http://localhost/echo".to_owned(),
            path: "/echo".to_owned(),
            query: Vec::new(),
            params: std::collections::BTreeMap::new(),
            headers: vec![("x-test".to_owned(), "v".to_owned())],
            body: vec![b'Z'; 100],
        };
        let http_err = v2_handle
            .call_http_request("http:echo", &req)
            .await
            .expect_err("oversized on-http-request return must be rejected");
        let inner_http_err = match &http_err {
            WasmHostError::Plugin { source, .. } => source.as_ref(),
            other => other,
        };
        assert!(
            matches!(
                inner_http_err,
                WasmHostError::PayloadTooLarge { max_bytes: 64, .. }
            ),
            "expected PayloadTooLarge for v2 http response, got: {http_err:?}"
        );
        v2_fiber.dispose().await.unwrap();
    }
}

// ---------------------------------------------------------------------------
// B2: Resource registry closes before guest dispose(), preventing hook leaks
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
  (import "cordis:plugin/events@0.1.0" (instance $events
    (export "subscribe" (func (param "event-name" string) (result (result u64 (error string)))))
  ))

  (core module $mem_mod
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
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))

  (alias export $events "subscribe" (func $ev_sub))
  (core func $core_ev_sub (canon lower (func $ev_sub) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 1))
    (import "env" "ev_sub" (func $ev_sub (param i32 i32 i32)))

    (data (i32.const 64) "{init_hex}")
    (data (i32.const 128) "{disp_hex}")

    ;; init: subscribes to init_topic, must succeed (tag == 0).
    (func (export "init") (param i32 i32) (result i32)
      (call $ev_sub (i32.const 64) (i32.const {init_len}) (i32.const 256))
      (if (i32.ne (i32.load8_u (i32.const 256)) (i32.const 0))
        (then (unreachable))
      )
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    ;; on-event: return Ok([])
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    ;; dispose: attempts to subscribe to dispose_topic; expects Err (tag == 1).
    ;; If subscribe unexpectedly succeeds (tag == 0), traps!
    (func (export "dispose") (result i32)
      (call $ev_sub (i32.const 128) (i32.const {disp_len}) (i32.const 256))
      (if (i32.eq (i32.load8_u (i32.const 256)) (i32.const 0))
        (then (unreachable))
      )
      (i32.store (i32.const 320) (i32.const 0))
      (i32.const 320)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "ev_sub" (func $core_ev_sub))
    ))
  ))

  (func $init_fn (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $on_event_fn (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $dispose_fn (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle
    (export "init" (func $init_fn))
    (export "on-event" (func $on_event_fn))
    (export "dispose" (func $dispose_fn))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle))
)
"#
    );
    wat::parse_str(&wat).expect("valid WAT component")
}

#[tokio::test]
async fn b2_dispose_closes_resource_registry_before_guest_dispose_and_leaks_zero_hooks() {
    let wasm = build_subscribe_in_dispose_plugin_wasm("topic:init", "topic:dispose-leak");
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["topic:init", "topic:dispose-leak"]);

    let compiled = loader.compile_bytes("dispose-sub-test", &wasm).unwrap();
    let observer = WasmPluginObserver::new();
    let comp =
        loader.into_component_with_observer(compiled, Inject::default(), Some(observer.clone()));

    let ctx = Context::new();
    let fiber = ctx
        .components()
        .use_component_with(
            comp,
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    assert_eq!(ctx.events().listener_count("topic:init"), 1);
    assert_eq!(ctx.events().listener_count("topic:dispose-leak"), 0);

    // Guest's dispose() calls events.subscribe("topic:dispose-leak") and traps if it succeeds.
    // Because PluginResourceRegistry is closed before guest dispose() runs, subscribe returns Err
    // and dispose() completes cleanly without trapping or leaking any subscription.
    fiber
        .dispose()
        .await
        .expect("dispose must reject subscribe-during-dispose and succeed cleanly");

    // Verify zero subscription handlers remain active on the host Context for either topic.
    assert_eq!(ctx.events().listener_count("topic:init"), 0);
    assert_eq!(ctx.events().listener_count("topic:dispose-leak"), 0);
}

// ---------------------------------------------------------------------------
// B3: Package manager bridge returns confined relative paths, never host realpath
// ---------------------------------------------------------------------------

#[cfg(feature = "package-manager-bridge")]
#[tokio::test]
async fn b3_package_manager_bridge_returns_confined_relative_paths_never_host_realpath() {
    use cordis_package_manager::{
        InstallState, PackageManager, PackageManagerConfig, PackageState,
    };
    use cordis_package_wasm::{
        GetPackageRequest, GetPackageResponse, ListPackagesResponse, ResolvePackageRequest,
        ResolvePackageResponse, decode_postcard, encode_postcard, package_manager_rpc_service,
    };

    let tmp = std::env::temp_dir().join(format!("cordis-wasm-sec-b3-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let pkg_dir = tmp.join("node_modules").join("alpha-pkg");
    let scoped_dir = tmp.join("@org").join("beta-pkg");
    std::fs::create_dir_all(&pkg_dir).unwrap();
    std::fs::create_dir_all(&scoped_dir).unwrap();

    let canonical_tmp = tmp.canonicalize().unwrap().to_string_lossy().into_owned();
    let pm = Arc::new(
        PackageManager::new(&tmp, PackageManagerConfig::default())
            .await
            .unwrap(),
    );
    let mut state = InstallState::new();
    state.insert(
        "node_modules/alpha-pkg".to_owned(),
        PackageState {
            name: "alpha-pkg".to_owned(),
            version: Some("1.2.3".to_owned()),
            resolution: "alpha-pkg@1.2.3".to_owned(),
            local: false,
            realpath: pkg_dir
                .canonicalize()
                .unwrap()
                .to_string_lossy()
                .into_owned(),
        },
    );
    pm.set_state(state).await;
    let svc = package_manager_rpc_service(pm);

    // 1. pm.get
    let get_bytes = svc
        .call(
            "get",
            encode_postcard(&GetPackageRequest {
                name: "alpha-pkg".to_owned(),
            })
            .unwrap(),
        )
        .await
        .unwrap();
    let get_resp: GetPackageResponse = decode_postcard(&get_bytes).unwrap();
    let pkg = get_resp.package.expect("alpha-pkg must be found");
    assert_eq!(pkg.realpath, "node_modules/alpha-pkg");
    assert!(
        !pkg.realpath.starts_with('/') && !pkg.realpath.contains(&canonical_tmp),
        "pm.get leaked host path: {}",
        pkg.realpath
    );

    // 2. pm.list
    let list_bytes = svc
        .call("list", encode_postcard(&()).unwrap())
        .await
        .unwrap();
    let list_resp: ListPackagesResponse = decode_postcard(&list_bytes).unwrap();
    assert!(!list_resp.packages.is_empty());
    for p in &list_resp.packages {
        assert!(
            !p.realpath.starts_with('/') && !p.realpath.contains(&canonical_tmp),
            "pm.list leaked host path: {}",
            p.realpath
        );
    }

    // 3. pm.resolve
    let res_bytes = svc
        .call(
            "resolve",
            encode_postcard(&ResolvePackageRequest {
                specifier: "@org/beta-pkg".to_owned(),
                from_dir: None,
            })
            .unwrap(),
        )
        .await
        .unwrap();
    let res: ResolvePackageResponse = decode_postcard(&res_bytes).unwrap();
    assert_eq!(res.resolved_path.as_deref(), Some("@org/beta-pkg"));
    assert!(
        !res.resolved_path
            .as_deref()
            .unwrap()
            .contains(&canonical_tmp),
        "pm.resolve leaked host path: {:?}",
        res.resolved_path
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
