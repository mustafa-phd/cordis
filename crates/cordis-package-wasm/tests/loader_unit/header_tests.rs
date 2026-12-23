use cordis_integrity::{MlDsa65Keypair, blake3_hash};
use cordis_package_wasm::error::{WasmHostError, WasmLifecycleStage};
use cordis_package_wasm::loader::WasmPluginLoader;
use cordis_package_wasm::manifest::WasmPluginManifest;
use cordis_package_wasm::signature::{WasmSignatureEnvelope, WasmTrustPolicy, WasmTrustStore};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "cordis-wasm-header-{prefix}-{}-{id}",
            std::process::id()
        ));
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

fn core_wasm_module_bytes() -> Vec<u8> {
    // Minimal valid core WebAssembly 1.0 module (`\0asm\x01\x00\x00\x00`).
    b"\0asm\x01\x00\x00\x00".to_vec()
}

fn assert_core_module_guidance(err: &WasmHostError, expect_plugin_context: bool) {
    let msg = err.to_string();
    assert!(
        msg.contains("Component Model"),
        "expected Component Model guidance in error: {msg}"
    );
    assert!(
        msg.contains("wasm-tools component new") && msg.contains("--adapt"),
        "expected wasm-tools component new --adapt guidance in error: {msg}"
    );
    if expect_plugin_context {
        assert_eq!(err.stage(), Some(WasmLifecycleStage::Compile));
        match err {
            WasmHostError::Plugin { source, .. } => {
                assert!(
                    matches!(source.as_ref(), WasmHostError::UnsupportedCoreModule { .. }),
                    "expected UnsupportedCoreModule source, got: {source:?}"
                );
            }
            other => panic!("expected contextualized Plugin error, got: {other:?}"),
        }
    } else {
        assert!(
            matches!(err, WasmHostError::UnsupportedCoreModule { path: Some(_) }),
            "expected UnsupportedCoreModule with file path, got: {err:?}"
        );
    }
}

#[tokio::test]
async fn rejects_core_wasm_modules_across_file_byte_signed_and_manifest_entrypoints() {
    let tmp = TempDir::new("core-reject");
    let core_bytes = core_wasm_module_bytes();
    let core_path = tmp.path.join("legacy-core.wasm");
    std::fs::write(&core_path, &core_bytes).expect("write core wasm");

    let kp = MlDsa65Keypair::generate().expect("generate keypair");
    let mut trust_store = WasmTrustStore::new();
    trust_store.insert(kp.public_key().clone());

    let allow_unsigned_loader = WasmPluginLoader::with_defaults()
        .expect("loader")
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    // 1. File entrypoints (sync & async) reject core 1.0 modules with UnsupportedCoreModule.
    let file_sync_err = allow_unsigned_loader
        .compile_file(&core_path)
        .err()
        .expect("compile_file must reject core module");
    assert_core_module_guidance(&file_sync_err, false);

    let file_async_err = allow_unsigned_loader
        .compile_file_async(&core_path)
        .await
        .err()
        .expect("compile_file_async must reject core module");
    assert_core_module_guidance(&file_async_err, false);

    // 2. Manifest file entrypoints (sync & async) reject core 1.0 modules.
    let manifest = WasmPluginManifest::new("legacy-core")
        .with_expected_blake3(blake3_hash(&core_bytes).to_hex());
    let manifest_file_sync_err = allow_unsigned_loader
        .compile_file_with_manifest(&core_path, &manifest)
        .err()
        .expect("compile_file_with_manifest must reject core module");
    assert_core_module_guidance(&manifest_file_sync_err, false);

    let manifest_file_async_err = allow_unsigned_loader
        .compile_file_with_manifest_async(&core_path, &manifest)
        .await
        .err()
        .expect("compile_file_with_manifest_async must reject core module");
    assert_core_module_guidance(&manifest_file_async_err, false);

    // 3. Byte entrypoints (sync & async) attach Compile context + UnsupportedCoreModule.
    let bytes_sync_err = allow_unsigned_loader
        .compile_bytes("legacy-core", &core_bytes)
        .err()
        .expect("compile_bytes must reject core module");
    assert_core_module_guidance(&bytes_sync_err, true);

    let bytes_async_err = allow_unsigned_loader
        .compile_bytes_async("legacy-core", core_bytes.clone())
        .await
        .err()
        .expect("compile_bytes_async must reject core module");
    assert_core_module_guidance(&bytes_async_err, true);

    // 4. Manifest byte entrypoints (sync & async) preserve digest verification ordering, then
    //    reject valid-digest core modules with UnsupportedCoreModule.
    let bad_manifest = WasmPluginManifest::new("legacy-core")
        .with_expected_blake3(blake3_hash(b"different").to_hex());
    assert!(matches!(
        allow_unsigned_loader.compile_bytes_with_manifest(&bad_manifest, &core_bytes),
        Err(WasmHostError::DigestMismatch { .. })
    ));

    let manifest_bytes_sync_err = allow_unsigned_loader
        .compile_bytes_with_manifest(&manifest, &core_bytes)
        .err()
        .expect("compile_bytes_with_manifest must reject core module");
    assert_core_module_guidance(&manifest_bytes_sync_err, true);

    let manifest_bytes_async_err = allow_unsigned_loader
        .compile_bytes_with_manifest_async(&manifest, core_bytes.clone())
        .await
        .err()
        .expect("compile_bytes_with_manifest_async must reject core module");
    assert_core_module_guidance(&manifest_bytes_async_err, true);

    // 5. Strict signed byte entrypoints reject unsigned core modules with UnsignedPluginRejected,
    //    and reject validly signed core modules with UnsupportedCoreModule.
    let strict_loader = WasmPluginLoader::with_defaults()
        .expect("strict loader")
        .with_trust_store(trust_store);
    assert!(matches!(
        strict_loader.compile_bytes("legacy-core", &core_bytes),
        Err(WasmHostError::UnsignedPluginRejected { .. })
    ));

    let envelope =
        WasmSignatureEnvelope::sign(kp.secret_key(), &core_bytes, Some("legacy-core".to_owned()))
            .expect("sign core module");
    let signed_sync_err = strict_loader
        .compile_signed_bytes("legacy-core", &core_bytes, &envelope)
        .err()
        .expect("compile_signed_bytes must reject signed core module");
    assert_core_module_guidance(&signed_sync_err, true);

    let signed_async_err = strict_loader
        .compile_signed_bytes_async("legacy-core", core_bytes, envelope)
        .await
        .err()
        .expect("compile_signed_bytes_async must reject signed core module");
    assert_core_module_guidance(&signed_async_err, true);
}

#[tokio::test]
async fn rejects_truncated_and_unknown_version_headers_without_panicking() {
    let tmp = TempDir::new("bad-headers");
    let loader = WasmPluginLoader::with_defaults()
        .expect("loader")
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    for (label, bytes) in [
        ("empty", b"".as_slice()),
        ("magic-only", b"\0asm".as_slice()),
        ("seven-bytes", b"\0asm\x01\x00\x00".as_slice()),
        ("unknown-version", b"\0asm\x99\x00\x00\x00".as_slice()),
    ] {
        let file_path = tmp.path.join(format!("{label}.wasm"));
        std::fs::write(&file_path, bytes).expect("write fixture");

        let file_err = loader
            .compile_file(&file_path)
            .err()
            .expect("compile_file must reject invalid header");
        assert!(
            matches!(file_err, WasmHostError::InvalidArtifact { .. }),
            "case {label}: expected InvalidArtifact, got {file_err:?}"
        );

        let bytes_err = loader
            .compile_bytes(label, bytes)
            .err()
            .expect("compile_bytes must reject invalid header");
        assert_eq!(bytes_err.stage(), Some(WasmLifecycleStage::Compile));
        match bytes_err {
            WasmHostError::Plugin { source, .. } => assert!(
                matches!(source.as_ref(), WasmHostError::InvalidArtifact { .. }),
                "case {label}: expected InvalidArtifact source, got {source:?}"
            ),
            other => panic!("case {label}: expected Plugin error, got {other:?}"),
        }
    }
}
