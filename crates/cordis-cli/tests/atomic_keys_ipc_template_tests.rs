#![forbid(unsafe_code)]
#![cfg(all(feature = "runtime", not(target_arch = "wasm32")))]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_cli::ipc::async_io::{read_frame, write_frame};
use cordis_cli::ipc::{
    DEFAULT_MAX_FRAME_SIZE, FRAME_HEADER_LEN, HeartbeatPayload, IpcError, IpcMessage, decode_frame,
    encode_frame,
};
use cordis_cli::scaffold::{BuiltinTemplate, CreateArgs, ScaffoldOptions, run_scaffold_with_args};
use cordis_cli::{KeygenOptions, load_secret_key, run_keygen};

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        static CTR: AtomicU64 = AtomicU64::new(0);
        let id = CTR.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "cordis-cli-atomic-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn atomic_0o600_secret_key_generation_cleans_up_temp_files_and_rejects_symlinks() {
    let dir = TempDir::new("keygen");
    let sk = dir.path().join("atomic.ml-dsa-65.sk");
    let pk = dir.path().join("atomic.ml-dsa-65.pk");

    // 1. Fresh generation (force = false) creates valid key with 0o600 permissions and no leftover temp files.
    let out = run_keygen(&KeygenOptions {
        out_secret: sk.to_string_lossy().into_owned(),
        out_public: pk.to_string_lossy().into_owned(),
        force: false,
    })
    .expect("initial keygen should succeed");
    assert_eq!(out.secret_key_path, sk);
    assert_eq!(out.public_key_path, pk);
    assert!(load_secret_key(&sk).is_ok());

    let leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
        .collect();
    assert!(
        leftovers.is_empty(),
        "unexpected leftover temp files after keygen: {leftovers:?}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let meta_initial = std::fs::symlink_metadata(&sk).unwrap();
        assert_eq!(meta_initial.permissions().mode() & 0o777, 0o600);
        let initial_ino = meta_initial.ino();

        // 2. Overwriting with force = true atomically swaps in a new 0o600 inode.
        run_keygen(&KeygenOptions {
            out_secret: sk.to_string_lossy().into_owned(),
            out_public: pk.to_string_lossy().into_owned(),
            force: true,
        })
        .expect("forced keygen should atomically replace existing key");
        let meta_replaced = std::fs::symlink_metadata(&sk).unwrap();
        assert_eq!(meta_replaced.permissions().mode() & 0o777, 0o600);
        assert_ne!(initial_ino, meta_replaced.ino());
        assert!(load_secret_key(&sk).is_ok());

        // 3. Reject both live and dangling symlink destinations without following or leaving temp files.
        let target_file = dir.path().join("protected.txt");
        std::fs::write(&target_file, "do-not-overwrite").unwrap();

        let live_link = dir.path().join("live-link.sk");
        std::os::unix::fs::symlink(&target_file, &live_link).unwrap();

        let dangling_target = dir.path().join("nonexistent-target.sk");
        let dangling_link = dir.path().join("dangling-link.sk");
        std::os::unix::fs::symlink(&dangling_target, &dangling_link).unwrap();

        for (label, link) in [("live", &live_link), ("dangling", &dangling_link)] {
            for force in [false, true] {
                let err = run_keygen(&KeygenOptions {
                    out_secret: link.to_string_lossy().into_owned(),
                    out_public: dir
                        .path()
                        .join(format!("{label}-{force}.pk"))
                        .to_string_lossy()
                        .into_owned(),
                    force,
                })
                .expect_err("symlink destination must be rejected");
                assert!(
                    err.contains("symlink"),
                    "expected symlink error for {label} (force={force}), got: {err}"
                );
            }
        }

        assert_eq!(
            std::fs::read_to_string(&target_file).unwrap(),
            "do-not-overwrite"
        );
        assert!(
            !dangling_target.exists(),
            "dangling symlink target must not be created"
        );
        let leftovers_after: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(
            leftovers_after.is_empty(),
            "unexpected leftover temp files after symlink rejection: {leftovers_after:?}"
        );
    }
}

#[tokio::test]
async fn strict_postcard_ipc_decoding_rejects_trailing_bytes() {
    let msg = IpcMessage::Heartbeat(HeartbeatPayload {
        timestamp_ms: 1_700_000_000_000,
    });
    let valid_frame = encode_frame(&msg, DEFAULT_MAX_FRAME_SIZE).expect("encode valid frame");

    // Sanity check: valid frame decodes cleanly via both sync and async paths.
    let (decoded, consumed) =
        decode_frame(&valid_frame, DEFAULT_MAX_FRAME_SIZE).expect("decode valid sync frame");
    assert_eq!(decoded, msg);
    assert_eq!(consumed, valid_frame.len());

    let mut async_buf = Vec::new();
    write_frame(&mut async_buf, &msg, DEFAULT_MAX_FRAME_SIZE)
        .await
        .expect("write async frame");
    let mut cursor = std::io::Cursor::new(async_buf);
    let async_decoded = read_frame(&mut cursor, DEFAULT_MAX_FRAME_SIZE)
        .await
        .expect("read async frame")
        .expect("expected Some(message)");
    assert_eq!(async_decoded, msg);

    // Construct a frame whose declared payload length includes extra trailing bytes.
    let mut polluted_payload = valid_frame[FRAME_HEADER_LEN..].to_vec();
    polluted_payload.extend_from_slice(&[0xde, 0xad]);
    let mut polluted_frame = Vec::with_capacity(FRAME_HEADER_LEN + polluted_payload.len());
    polluted_frame.extend_from_slice(&(polluted_payload.len() as u32).to_be_bytes());
    polluted_frame.extend_from_slice(&polluted_payload);

    let sync_err = decode_frame(&polluted_frame, DEFAULT_MAX_FRAME_SIZE)
        .expect_err("sync decode_frame must reject trailing bytes");
    assert!(
        matches!(sync_err, IpcError::Decode(_)),
        "expected IpcError::Decode from decode_frame, got: {sync_err:?}"
    );

    let mut polluted_cursor = std::io::Cursor::new(polluted_frame);
    let async_err = read_frame(&mut polluted_cursor, DEFAULT_MAX_FRAME_SIZE)
        .await
        .expect_err("async read_frame must reject trailing bytes");
    assert!(
        matches!(async_err, IpcError::Decode(_)),
        "expected IpcError::Decode from read_frame, got: {async_err:?}"
    );
}

#[test]
fn rust_app_template_has_no_inline_cfg_test_and_scaffolds_tests_file() {
    let files = BuiltinTemplate::RustApp.files();

    let main_rs = files
        .iter()
        .find(|f| f.path == "src/main.rs")
        .expect("rust-app template must embed src/main.rs")
        .contents;
    assert!(
        !main_rs.contains("#[cfg(test)]"),
        "rust-app src/main.rs must not contain inline #[cfg(test)]"
    );

    let lib_rs = files
        .iter()
        .find(|f| f.path == "src/lib.rs")
        .expect("rust-app template must embed src/lib.rs")
        .contents;
    assert!(
        !lib_rs.contains("#[cfg(test)]"),
        "rust-app src/lib.rs must not contain inline #[cfg(test)]"
    );

    let test_file = files
        .iter()
        .find(|f| f.path == "tests/health_tests.rs")
        .expect("rust-app template must embed tests/health_tests.rs")
        .contents;
    assert!(test_file.contains("#[test]"));
    assert!(test_file.contains("#[tokio::test]"));

    // Scaffold a rust-app project and verify files on disk and placeholder substitution.
    let dir = TempDir::new("scaffold-rust-app");
    let code = run_scaffold_with_args(
        ScaffoldOptions::default(),
        CreateArgs {
            template: Some("rust-app".to_string()),
            project: Some("my-demo-app".to_string()),
            yes: true,
            ..Default::default()
        },
        dir.path(),
    );
    assert_eq!(code, 0, "scaffolding rust-app should succeed");

    let proj = dir.path().join("my-demo-app");
    let disk_main = std::fs::read_to_string(proj.join("src/main.rs")).unwrap();
    let disk_lib = std::fs::read_to_string(proj.join("src/lib.rs")).unwrap();
    let disk_tests = std::fs::read_to_string(proj.join("tests/health_tests.rs")).unwrap();

    assert!(!disk_main.contains("#[cfg(test)]"));
    assert!(disk_main.contains("my_demo_app::mount_routes"));
    assert!(!disk_lib.contains("#[cfg(test)]"));
    assert!(disk_lib.contains("my-demo-app"));
    assert!(disk_tests.contains("use my_demo_app::{"));
    assert!(disk_tests.contains("\"my-demo-app\""));
    assert!(!disk_tests.contains("{{crate_name}}"));
    assert!(!disk_tests.contains("{{project_name}}"));
}
