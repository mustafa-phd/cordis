use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_core::integrity::{Blake3Hash, IntegrityError, blake3_hash};
use cordis_package_manager::backup::*;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-pm-backup-{}-{}-{seq}",
        label,
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn removes_newly_created_files_on_restore() {
    let dir = temp_dir("missing");
    let path = dir.join("created.txt");
    let backup = FileBackup::create([&path]).await.unwrap();
    tokio::fs::write(&path, b"new").await.unwrap();
    backup.restore().await.unwrap();
    assert!(!path.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn restores_unix_mode_and_content() {
    use std::os::unix::fs::PermissionsExt;

    let dir = temp_dir("mode");
    let path = dir.join(".npmrc");
    tokio::fs::write(&path, b"secret\n").await.unwrap();
    tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .await
        .unwrap();

    let backup = FileBackup::create([&path]).await.unwrap();
    tokio::fs::remove_file(&path).await.unwrap();
    tokio::fs::write(&path, b"changed\n").await.unwrap();
    tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
        .await
        .unwrap();

    backup.restore().await.unwrap();
    assert_eq!(tokio::fs::read_to_string(&path).await.unwrap(), "secret\n");
    let mode = tokio::fs::metadata(&path)
        .await
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn restores_symlink_and_target_when_replaced_by_file() {
    let dir = temp_dir("symlink");
    let target = dir.join("shared.npmrc");
    let link = dir.join(".npmrc");
    tokio::fs::write(&target, b"shared\n").await.unwrap();
    tokio::fs::symlink("shared.npmrc", &link).await.unwrap();

    let backup = FileBackup::create([&link]).await.unwrap();
    tokio::fs::remove_file(&link).await.unwrap();
    tokio::fs::write(&link, b"changed\n").await.unwrap();
    tokio::fs::write(&target, b"also changed\n").await.unwrap();

    backup.restore().await.unwrap();
    assert!(
        tokio::fs::symlink_metadata(&link)
            .await
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        tokio::fs::read_link(&link).await.unwrap(),
        PathBuf::from("shared.npmrc")
    );
    assert_eq!(
        tokio::fs::read_to_string(&target).await.unwrap(),
        "shared\n"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn restores_dangling_symlink() {
    let dir = temp_dir("dangling");
    let link = dir.join("dangling.link");
    tokio::fs::symlink("nonexistent-target", &link)
        .await
        .unwrap();

    let backup = FileBackup::create([&link]).await.unwrap();
    tokio::fs::remove_file(&link).await.unwrap();
    tokio::fs::write(&link, b"regular").await.unwrap();

    backup.restore().await.unwrap();
    assert_eq!(
        tokio::fs::read_link(&link).await.unwrap(),
        PathBuf::from("nonexistent-target")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn computes_blake3_digests_and_records_verifiable_ledger_on_create_and_restore() {
    let dir = temp_dir("digest-ledger");
    let a = dir.join("package.json");
    let b = dir.join("missing.lock");
    tokio::fs::write(&a, b"{\"name\":\"cordis\"}\n")
        .await
        .unwrap();

    let backup = FileBackup::create([&a, &b]).await.unwrap();
    let expected_digest = blake3_hash(b"{\"name\":\"cordis\"}\n");
    assert_eq!(backup.digest_for(&a), Some(expected_digest));
    assert_eq!(backup.digest_for(&b), None);

    let create_ledger = backup.ledger();
    assert_eq!(create_ledger.len(), 2);
    assert_eq!(create_ledger.get(0).unwrap().kind, "backup.create");
    assert_eq!(create_ledger.get(1).unwrap().kind, "backup.create");
    assert!(create_ledger.verify().is_ok());
    let create_head = backup.ledger_head();
    assert_ne!(create_head, Blake3Hash::ZERO);

    tokio::fs::write(&a, b"mutated").await.unwrap();
    tokio::fs::write(&b, b"created").await.unwrap();

    backup.restore().await.unwrap();
    assert_eq!(
        tokio::fs::read_to_string(&a).await.unwrap(),
        "{\"name\":\"cordis\"}\n"
    );
    assert!(!b.exists());

    let full_ledger = backup.ledger();
    assert_eq!(full_ledger.len(), 4);
    assert_eq!(full_ledger.get(2).unwrap().kind, "backup.restore");
    assert_eq!(full_ledger.get(2).unwrap().prev_hash, create_head);
    assert_eq!(full_ledger.get(3).unwrap().kind, "backup.restore");
    assert!(full_ledger.verify().is_ok());
    assert!(backup.verify_integrity().is_ok());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn rejects_tampered_snapshot_content_on_restore_without_overwriting_target() {
    let dir = temp_dir("tamper-content");
    let path = dir.join("manifest.json");
    tokio::fs::write(&path, b"original-content").await.unwrap();

    let mut backup = FileBackup::create([&path]).await.unwrap();
    tokio::fs::write(&path, b"live-content").await.unwrap();

    // Simulate in-memory tampering of the backed-up content bytes.
    backup.tamper_snapshot_content(0, b"tampered-content".to_vec());

    let err = backup.restore().await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("BLAKE3 digest mismatch"));
    // Target file must NOT have been overwritten with tampered bytes.
    assert_eq!(
        tokio::fs::read_to_string(&path).await.unwrap(),
        "live-content"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn rejects_tampered_expected_digest_on_restore() {
    let dir = temp_dir("tamper-digest");
    let path = dir.join("lockfile.yaml");
    tokio::fs::write(&path, b"lock: v1\n").await.unwrap();

    let mut backup = FileBackup::create([&path]).await.unwrap();
    backup.tamper_snapshot_hash(0, Blake3Hash::from_bytes([0x55; 32]));

    assert!(matches!(
        backup.verify_integrity(),
        Err(IntegrityError::DigestMismatch { .. })
    ));
    let err = backup.restore().await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn rejects_tampered_ledger_on_restore() {
    let dir = temp_dir("tamper-ledger");
    let path = dir.join("config.json");
    tokio::fs::write(&path, b"{}\n").await.unwrap();

    let backup = FileBackup::create([&path]).await.unwrap();
    // Corrupt the ledger's entry_hash.
    backup.tamper_ledger_entry_hash(0, Blake3Hash::from_bytes([0xEE; 32]));

    assert!(matches!(
        backup.verify_integrity(),
        Err(IntegrityError::EntryHashMismatch { index: 0, .. })
    ));
    let err = backup.restore().await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn restore_ignores_preplanted_predictable_temp_symlinks() {
    use std::os::unix::fs::PermissionsExt;

    let dir = temp_dir("symlink-temp-attack");
    let target = dir.join(".npmrc");
    let canary = dir.join("canary.txt");

    tokio::fs::write(&target, b"original-secret\n")
        .await
        .unwrap();
    tokio::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))
        .await
        .unwrap();
    tokio::fs::write(&canary, b"do-not-touch\n").await.unwrap();
    tokio::fs::set_permissions(&canary, std::fs::Permissions::from_mode(0o640))
        .await
        .unwrap();

    let backup = FileBackup::create([&target]).await.unwrap();
    tokio::fs::write(&target, b"mutated\n").await.unwrap();

    // Pre-plant symlinks at predictable sibling `<target>.<pid>.<seq>.tmp` paths.
    let pid = std::process::id();
    let seq_base = TEMP_SEQ.load(Ordering::Relaxed);
    for seq in seq_base..seq_base + 16 {
        let mut link_name = target.as_os_str().to_os_string();
        link_name.push(format!(".{pid}.{seq}.tmp"));
        tokio::fs::symlink(&canary, PathBuf::from(link_name))
            .await
            .unwrap();
    }

    backup.restore().await.unwrap();

    assert_eq!(
        tokio::fs::read_to_string(&target).await.unwrap(),
        "original-secret\n"
    );
    assert_eq!(
        tokio::fs::metadata(&target)
            .await
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    // Canary content and permissions must remain untouched.
    assert_eq!(
        tokio::fs::read_to_string(&canary).await.unwrap(),
        "do-not-touch\n"
    );
    assert_eq!(
        tokio::fs::metadata(&canary)
            .await
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn restore_removes_staging_file_when_rename_fails() {
    let dir = temp_dir("rename-fail-cleanup");
    let target = dir.join("package.json");
    tokio::fs::write(&target, b"{\"name\":\"cordis\"}\n")
        .await
        .unwrap();

    let backup = FileBackup::create([&target]).await.unwrap();

    // Replace target with a non-empty directory so `rename(&temp, &target)` fails.
    tokio::fs::remove_file(&target).await.unwrap();
    tokio::fs::create_dir_all(target.join("nested"))
        .await
        .unwrap();

    let err = backup.restore().await.unwrap_err();
    assert_ne!(err.kind(), io::ErrorKind::InvalidData);

    let mut leftover_tmp = Vec::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        if name.ends_with(".tmp") {
            leftover_tmp.push(name);
        }
    }
    assert!(
        leftover_tmp.is_empty(),
        "expected no leftover staging files, found: {leftover_tmp:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
