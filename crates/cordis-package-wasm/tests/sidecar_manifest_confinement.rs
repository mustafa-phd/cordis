#![cfg(not(target_arch = "wasm32"))]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_package_wasm::manifest::{
    DEFAULT_MAX_SIDECAR_MANIFEST_BYTES, load_wasm_sidecar_manifest_confined,
};
use cordis_package_wasm::{
    WasmHostError, WasmPluginManifest, encode_postcard, load_wasm_sidecar_manifest,
};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("cordis-wasm-sidecar-{prefix}-{pid}-{id}"));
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

#[test]
fn valid_confined_sidecar_loads_and_returns_none_when_absent() {
    let temp = TempDir::new("confined-valid");
    let base_dir = temp.path.join("workspace");
    let nested_dir = base_dir.join("plugins");
    std::fs::create_dir_all(&nested_dir).unwrap();

    let wasm_path = nested_dir.join("demo.wasm");
    std::fs::write(&wasm_path, b"\0asm\x0d\x00\x01\x00").unwrap();

    // Absent sidecar -> Ok(None).
    assert!(
        load_wasm_sidecar_manifest_confined(
            &wasm_path,
            Some(&base_dir),
            DEFAULT_MAX_SIDECAR_MANIFEST_BYTES,
        )
        .unwrap()
        .is_none()
    );

    // Valid `.manifest.postcard` inside base_dir.
    let alt_path = nested_dir.join("demo.manifest.postcard");
    let alt_manifest = WasmPluginManifest::new("alt-confined").with_allowed_events(["evt.alt"]);
    std::fs::write(&alt_path, encode_postcard(&alt_manifest).unwrap()).unwrap();

    let (loaded_path, loaded) = load_wasm_sidecar_manifest_confined(
        &wasm_path,
        Some(&base_dir),
        DEFAULT_MAX_SIDECAR_MANIFEST_BYTES,
    )
    .unwrap()
    .expect("alt sidecar must load");
    assert_eq!(loaded_path, std::fs::canonicalize(&alt_path).unwrap());
    assert_eq!(loaded.name, "alt-confined");

    // Valid `.wasm.postcard` takes precedence over `.manifest.postcard`.
    let direct_path = nested_dir.join("demo.wasm.postcard");
    let direct_manifest =
        WasmPluginManifest::new("direct-confined").with_allowed_events(["evt.direct"]);
    std::fs::write(&direct_path, encode_postcard(&direct_manifest).unwrap()).unwrap();

    let (loaded_path, loaded) = load_wasm_sidecar_manifest_confined(
        &wasm_path,
        Some(&base_dir),
        DEFAULT_MAX_SIDECAR_MANIFEST_BYTES,
    )
    .unwrap()
    .expect("direct sidecar must load");
    assert_eq!(loaded_path, std::fs::canonicalize(&direct_path).unwrap());
    assert_eq!(loaded.name, "direct-confined");

    // Relative wasm_path resolved against base_dir also works.
    let rel_wasm = PathBuf::from("plugins").join("demo.wasm");
    let (rel_loaded_path, rel_loaded) = load_wasm_sidecar_manifest_confined(
        &rel_wasm,
        Some(&base_dir),
        DEFAULT_MAX_SIDECAR_MANIFEST_BYTES,
    )
    .unwrap()
    .expect("relative wasm path sidecar must load");
    assert_eq!(
        rel_loaded_path,
        std::fs::canonicalize(&direct_path).unwrap()
    );
    assert_eq!(rel_loaded.name, "direct-confined");
}

#[cfg(unix)]
#[test]
fn confined_sidecar_allows_in_root_symlink_and_rejects_escape_and_dangling_symlinks() {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new("confined-symlinks");
    let base_dir = temp.path.join("workspace");
    let outside_dir = temp.path.join("outside");
    std::fs::create_dir_all(&base_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    let in_root_target = base_dir.join("shared.postcard");
    let in_root_manifest = WasmPluginManifest::new("in-root-linked");
    std::fs::write(&in_root_target, encode_postcard(&in_root_manifest).unwrap()).unwrap();

    let outside_target = outside_dir.join("secret.postcard");
    let outside_manifest = WasmPluginManifest::new("escaped-secret");
    std::fs::write(&outside_target, encode_postcard(&outside_manifest).unwrap()).unwrap();

    // 1. In-root symlink succeeds.
    let ok_wasm = base_dir.join("ok.wasm");
    std::fs::write(&ok_wasm, b"\0asm\x0d\x00\x01\x00").unwrap();
    symlink(&in_root_target, base_dir.join("ok.wasm.postcard")).unwrap();
    let (loaded_path, loaded) = load_wasm_sidecar_manifest_confined(
        &ok_wasm,
        Some(&base_dir),
        DEFAULT_MAX_SIDECAR_MANIFEST_BYTES,
    )
    .unwrap()
    .expect("in-root symlink sidecar must load");
    assert_eq!(loaded_path, std::fs::canonicalize(&in_root_target).unwrap());
    assert_eq!(loaded.name, "in-root-linked");

    // 2. Escaping symlink at `.wasm.postcard` fails with CapabilityDenied.
    let esc_direct_wasm = base_dir.join("esc-direct.wasm");
    std::fs::write(&esc_direct_wasm, b"\0asm\x0d\x00\x01\x00").unwrap();
    symlink(&outside_target, base_dir.join("esc-direct.wasm.postcard")).unwrap();
    let err = load_wasm_sidecar_manifest_confined(
        &esc_direct_wasm,
        Some(&base_dir),
        DEFAULT_MAX_SIDECAR_MANIFEST_BYTES,
    )
    .expect_err("escaping .wasm.postcard symlink must be rejected");
    assert!(
        matches!(err, WasmHostError::CapabilityDenied(_)),
        "expected CapabilityDenied, got {err:?}"
    );

    // 3. Escaping symlink at `.manifest.postcard` fails with CapabilityDenied.
    let esc_alt_wasm = base_dir.join("esc-alt.wasm");
    std::fs::write(&esc_alt_wasm, b"\0asm\x0d\x00\x01\x00").unwrap();
    symlink(&outside_target, base_dir.join("esc-alt.manifest.postcard")).unwrap();
    let err = load_wasm_sidecar_manifest_confined(
        &esc_alt_wasm,
        Some(&base_dir),
        DEFAULT_MAX_SIDECAR_MANIFEST_BYTES,
    )
    .expect_err("escaping .manifest.postcard symlink must be rejected");
    assert!(
        matches!(err, WasmHostError::CapabilityDenied(_)),
        "expected CapabilityDenied, got {err:?}"
    );

    // 4. Dangling symlink at `.wasm.postcard` fails closed (NOT Ok(None)).
    let dangling_wasm = base_dir.join("dangling.wasm");
    std::fs::write(&dangling_wasm, b"\0asm\x0d\x00\x01\x00").unwrap();
    symlink(
        outside_dir.join("does-not-exist.postcard"),
        base_dir.join("dangling.wasm.postcard"),
    )
    .unwrap();
    let err = load_wasm_sidecar_manifest_confined(
        &dangling_wasm,
        Some(&base_dir),
        DEFAULT_MAX_SIDECAR_MANIFEST_BYTES,
    )
    .expect_err("dangling .wasm.postcard symlink must fail closed");
    assert!(
        matches!(err, WasmHostError::CapabilityDenied(_)),
        "expected CapabilityDenied for dangling symlink, got {err:?}"
    );

    // Unconfined loader also fails closed on a dangling symlink instead of returning Ok(None).
    let unconfined_err = load_wasm_sidecar_manifest(&dangling_wasm)
        .expect_err("unconfined loader must fail closed on dangling symlink");
    assert!(
        matches!(unconfined_err, WasmHostError::InvalidManifest(_)),
        "expected InvalidManifest for unconfined dangling symlink, got {unconfined_err:?}"
    );
}

#[test]
fn oversized_sidecar_is_rejected_for_confined_and_unconfined_loaders() {
    let temp = TempDir::new("oversized");
    let base_dir = temp.path.join("workspace");
    std::fs::create_dir_all(&base_dir).unwrap();

    let wasm_path = base_dir.join("big.wasm");
    std::fs::write(&wasm_path, b"\0asm\x0d\x00\x01\x00").unwrap();

    // Custom tight cap: 64 bytes max, 65-byte sidecar rejected with FileTooLarge.
    let sidecar_path = base_dir.join("big.wasm.postcard");
    std::fs::write(&sidecar_path, vec![0xAA; 65]).unwrap();
    let err = load_wasm_sidecar_manifest_confined(&wasm_path, Some(&base_dir), 64)
        .expect_err("sidecar larger than custom max_bytes must be rejected");
    assert!(
        matches!(
            err,
            WasmHostError::FileTooLarge {
                actual_bytes: 65,
                max_bytes: 64,
                ..
            }
        ),
        "expected FileTooLarge(65 > 64), got {err:?}"
    );

    // Default cap: DEFAULT_MAX_SIDECAR_MANIFEST_BYTES + 1 rejected by both APIs.
    let oversized_len = DEFAULT_MAX_SIDECAR_MANIFEST_BYTES + 1;
    std::fs::write(&sidecar_path, vec![0xBB; oversized_len]).unwrap();

    let confined_err = load_wasm_sidecar_manifest_confined(
        &wasm_path,
        Some(&base_dir),
        DEFAULT_MAX_SIDECAR_MANIFEST_BYTES,
    )
    .expect_err("sidecar exceeding DEFAULT_MAX_SIDECAR_MANIFEST_BYTES must be rejected");
    assert!(
        matches!(
            confined_err,
            WasmHostError::FileTooLarge {
                actual_bytes,
                max_bytes,
                ..
            } if actual_bytes == oversized_len as u64 && max_bytes == DEFAULT_MAX_SIDECAR_MANIFEST_BYTES
        ),
        "expected FileTooLarge for confined loader, got {confined_err:?}"
    );

    let unconfined_err = load_wasm_sidecar_manifest(&wasm_path)
        .expect_err("unconfined loader must enforce DEFAULT_MAX_SIDECAR_MANIFEST_BYTES");
    assert!(
        matches!(
            unconfined_err,
            WasmHostError::FileTooLarge {
                actual_bytes,
                max_bytes,
                ..
            } if actual_bytes == oversized_len as u64 && max_bytes == DEFAULT_MAX_SIDECAR_MANIFEST_BYTES
        ),
        "expected FileTooLarge for unconfined loader, got {unconfined_err:?}"
    );
}

#[test]
fn non_regular_file_directory_at_sidecar_path_is_rejected() {
    let temp = TempDir::new("non-regular");
    let base_dir = temp.path.join("workspace");
    std::fs::create_dir_all(&base_dir).unwrap();

    // Directory at `.wasm.postcard`.
    let wasm_direct = base_dir.join("dir-direct.wasm");
    std::fs::write(&wasm_direct, b"\0asm\x0d\x00\x01\x00").unwrap();
    std::fs::create_dir_all(base_dir.join("dir-direct.wasm.postcard")).unwrap();

    let err = load_wasm_sidecar_manifest_confined(
        &wasm_direct,
        Some(&base_dir),
        DEFAULT_MAX_SIDECAR_MANIFEST_BYTES,
    )
    .expect_err("directory at .wasm.postcard must be rejected");
    assert!(
        matches!(err, WasmHostError::InvalidManifest(ref msg) if msg.contains("regular file")),
        "expected InvalidManifest mentioning regular file, got {err:?}"
    );

    let unconfined_err = load_wasm_sidecar_manifest(&wasm_direct)
        .expect_err("unconfined loader must reject directory at .wasm.postcard");
    assert!(
        matches!(unconfined_err, WasmHostError::InvalidManifest(ref msg) if msg.contains("regular file")),
        "expected InvalidManifest mentioning regular file, got {unconfined_err:?}"
    );

    // Directory at `.manifest.postcard`.
    let wasm_alt = base_dir.join("dir-alt.wasm");
    std::fs::write(&wasm_alt, b"\0asm\x0d\x00\x01\x00").unwrap();
    std::fs::create_dir_all(base_dir.join("dir-alt.manifest.postcard")).unwrap();

    let err = load_wasm_sidecar_manifest_confined(
        &wasm_alt,
        Some(&base_dir),
        DEFAULT_MAX_SIDECAR_MANIFEST_BYTES,
    )
    .expect_err("directory at .manifest.postcard must be rejected");
    assert!(
        matches!(err, WasmHostError::InvalidManifest(ref msg) if msg.contains("regular file")),
        "expected InvalidManifest mentioning regular file, got {err:?}"
    );
}
