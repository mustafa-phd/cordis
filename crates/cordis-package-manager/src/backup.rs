//! Transactional file backup with symlink preservation, Unix file-mode restoration,
//! atomic temp-file renames, BLAKE3 digest verification, and a verifiable audit ledger.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_core::integrity::{
    Blake3Hash, Blake3Hasher, IntegrityError, IntegrityLedger, blake3_hash,
};
use tokio::io::AsyncWriteExt;

use crate::files::{is_missing, realpath, resolve_path};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

const BACKUP_LEDGER_DOMAIN: &[u8] = b"cordis:package-manager:backup:v1\0";

#[derive(Debug, Clone)]
struct Snapshot {
    link: Option<PathBuf>,
    /// Absent for a dangling symlink.
    content: Option<Vec<u8>>,
    /// BLAKE3 digest of `content`, computed during `FileBackup::create`.
    content_hash: Option<Blake3Hash>,
    #[cfg(unix)]
    mode: Option<u32>,
}

#[derive(Debug)]
struct BackupLedger(Mutex<IntegrityLedger>);

impl BackupLedger {
    fn new() -> Self {
        Self(Mutex::new(IntegrityLedger::new()))
    }

    fn append(&self, kind: &str, payload_hash: Blake3Hash) {
        let mut guard = self.0.lock().unwrap_or_else(|err| err.into_inner());
        guard.append(kind, payload_hash);
    }

    fn verify(&self) -> Result<(), IntegrityError> {
        let guard = self.0.lock().unwrap_or_else(|err| err.into_inner());
        guard.verify()
    }

    fn head(&self) -> Blake3Hash {
        let guard = self.0.lock().unwrap_or_else(|err| err.into_inner());
        guard.head()
    }

    fn snapshot(&self) -> IntegrityLedger {
        let guard = self.0.lock().unwrap_or_else(|err| err.into_inner());
        guard.clone()
    }
}

impl Clone for BackupLedger {
    fn clone(&self) -> Self {
        Self(Mutex::new(self.snapshot()))
    }
}

fn backup_entry_payload_hash(event: &str, path: &Path, snap: Option<&Snapshot>) -> Blake3Hash {
    let mut hasher = Blake3Hasher::new();
    hasher
        .update(BACKUP_LEDGER_DOMAIN)
        .update_len_prefixed(event.as_bytes())
        .update_len_prefixed(path.as_os_str().as_encoded_bytes());
    match snap {
        None => {
            hasher.update(&[0u8]);
        }
        Some(file) => {
            hasher.update(&[1u8]);
            match &file.link {
                Some(link) => {
                    hasher
                        .update(&[1u8])
                        .update_len_prefixed(link.as_os_str().as_encoded_bytes());
                }
                None => {
                    hasher.update(&[0u8]);
                }
            }
            match &file.content_hash {
                Some(hash) => {
                    hasher.update(&[1u8]).update(hash.as_bytes());
                }
                None => {
                    hasher.update(&[0u8]);
                }
            }
            #[cfg(unix)]
            match file.mode {
                Some(mode) => {
                    hasher.update(&[1u8]).update(&mode.to_le_bytes());
                }
                None => {
                    hasher.update(&[0u8]);
                }
            }
        }
    }
    hasher.finalize()
}

async fn snapshot(path: &Path) -> io::Result<Option<Snapshot>> {
    let link = match tokio::fs::symlink_metadata(path).await {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                Some(tokio::fs::read_link(path).await?)
            } else {
                None
            }
        }
        Err(err) if is_missing(&err) => return Ok(None),
        Err(err) => return Err(err),
    };

    match tokio::try_join!(tokio::fs::read(path), tokio::fs::metadata(path)) {
        Ok((content, meta)) => {
            #[cfg(unix)]
            let mode = {
                use std::os::unix::fs::PermissionsExt;
                Some(meta.permissions().mode() & 0o7777)
            };
            #[cfg(not(unix))]
            let _ = meta;

            let content_hash = Some(blake3_hash(&content));
            Ok(Some(Snapshot {
                link,
                content: Some(content),
                content_hash,
                #[cfg(unix)]
                mode,
            }))
        }
        Err(err) if link.is_some() && is_missing(&err) => Ok(Some(Snapshot {
            link,
            content: None,
            content_hash: None,
            #[cfg(unix)]
            mode: None,
        })),
        Err(err) => Err(err),
    }
}

async fn remove_if_exists(path: &Path) -> io::Result<()> {
    match tokio::fs::remove_file(path).await {
        Ok(()) => Ok(()),
        Err(err) if is_missing(&err) => Ok(()),
        Err(err) => Err(err),
    }
}

/// Snapshot of a set of project files that can be atomically restored on failure,
/// with BLAKE3 digest verification and a hash-chained [`IntegrityLedger`].
#[derive(Debug, Clone)]
pub struct FileBackup {
    files: Vec<(PathBuf, Option<Snapshot>)>,
    index: HashMap<PathBuf, usize>,
    ledger: BackupLedger,
}

impl FileBackup {
    /// Capture a snapshot of every path in `paths`, computing BLAKE3 digests and
    /// recording each capture in the verifiable ledger.
    pub async fn create<I, P>(paths: I) -> io::Result<Self>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        let mut files = Vec::new();
        let mut index = HashMap::new();
        let ledger = BackupLedger::new();
        for p in paths {
            let path = p.as_ref().to_path_buf();
            let snap = snapshot(&path).await?;
            let payload_hash = backup_entry_payload_hash("backup.create", &path, snap.as_ref());
            ledger.append("backup.create", payload_hash);
            let pos = files.len();
            index.insert(path.clone(), pos);
            files.push((path, snap));
        }
        Ok(Self {
            files,
            index,
            ledger,
        })
    }

    /// Return the BLAKE3 digest recorded for `path` during [`Self::create`] in O(1) time.
    pub fn digest_for(&self, path: &Path) -> Option<Blake3Hash> {
        let &pos = self.index.get(path)?;
        self.files
            .get(pos)
            .and_then(|(_, snap)| snap.as_ref())
            .and_then(|snap| snap.content_hash)
    }

    /// Return a cloned snapshot of this backup's verifiable [`IntegrityLedger`].
    pub fn ledger(&self) -> IntegrityLedger {
        self.ledger.snapshot()
    }

    /// Return the current BLAKE3 head digest of this backup's ledger in O(1) time.
    pub fn ledger_head(&self) -> Blake3Hash {
        self.ledger.head()
    }

    /// Verify both the backup's hash-chain ledger and every captured snapshot's BLAKE3 digest.
    pub fn verify_integrity(&self) -> Result<(), IntegrityError> {
        self.ledger.verify()?;
        for (path, entry) in &self.files {
            if let Some(file) = entry {
                match (&file.content, file.content_hash) {
                    (Some(content), Some(expected)) => {
                        let actual = blake3_hash(content);
                        if actual != expected {
                            return Err(IntegrityError::DigestMismatch {
                                label: path.display().to_string(),
                                expected,
                                actual,
                            });
                        }
                    }
                    (None, None) => {}
                    (Some(content), None) => {
                        return Err(IntegrityError::DigestMismatch {
                            label: path.display().to_string(),
                            expected: Blake3Hash::ZERO,
                            actual: blake3_hash(content),
                        });
                    }
                    (None, Some(expected)) => {
                        return Err(IntegrityError::DigestMismatch {
                            label: path.display().to_string(),
                            expected,
                            actual: Blake3Hash::ZERO,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// Verify all recorded BLAKE3 digests and the ledger, then restore all snapshotted
    /// files, symlinks, and Unix permissions atomically, recording restore entries in the ledger.
    pub async fn restore(&self) -> io::Result<()> {
        self.verify_integrity()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;

        for (path, entry) in &self.files {
            let Some(file) = entry else {
                remove_if_exists(path).await?;
                let payload_hash = backup_entry_payload_hash("backup.restore", path, None);
                self.ledger.append("backup.restore", payload_hash);
                continue;
            };

            let mut target = path.clone();
            if let Some(ref link_target) = file.link {
                let current_link = tokio::fs::read_link(path).await.ok();
                if current_link.as_deref() != Some(link_target.as_path()) {
                    remove_if_exists(path).await?;
                    if let Some(parent) = path.parent() {
                        tokio::fs::create_dir_all(parent).await?;
                    }
                    create_symlink(link_target, path).await?;
                }
                if file.content.is_none() {
                    let payload_hash =
                        backup_entry_payload_hash("backup.restore", path, Some(file));
                    self.ledger.append("backup.restore", payload_hash);
                    continue;
                }
                target = match realpath(path).await {
                    Ok(real) => real,
                    Err(_) => {
                        let base = path.parent().unwrap_or_else(|| Path::new("."));
                        resolve_path(base, link_target)
                    }
                };
            }

            let Some(ref content) = file.content else {
                let payload_hash = backup_entry_payload_hash("backup.restore", path, Some(file));
                self.ledger.append("backup.restore", payload_hash);
                continue;
            };

            let expected_hash = file.content_hash.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("missing BLAKE3 digest for backup path {}", path.display()),
                )
            })?;

            if let Some(parent) = target.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }

            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let mut temp_name = target.as_os_str().to_os_string();
            temp_name.push(format!(".{}.{seq}.tmp", std::process::id()));
            let temp = PathBuf::from(temp_name);

            let mut open = tokio::fs::OpenOptions::new();
            open.write(true).create(true).truncate(true);
            #[cfg(unix)]
            if let Some(mode) = file.mode {
                open.mode(mode);
            }
            let mut f = open.open(&temp).await?;
            f.write_all(content).await?;
            f.flush().await?;
            drop(f);

            #[cfg(unix)]
            if let Some(mode) = file.mode {
                use std::os::unix::fs::PermissionsExt;
                tokio::fs::set_permissions(&temp, std::fs::Permissions::from_mode(mode)).await?;
            }

            tokio::fs::rename(&temp, &target).await?;

            // Verify on-disk restored content matches the recorded BLAKE3 digest.
            let restored_bytes = tokio::fs::read(&target).await?;
            let restored_hash = blake3_hash(&restored_bytes);
            if restored_hash != expected_hash {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    IntegrityError::DigestMismatch {
                        label: target.display().to_string(),
                        expected: expected_hash,
                        actual: restored_hash,
                    }
                    .to_string(),
                ));
            }

            let payload_hash = backup_entry_payload_hash("backup.restore", path, Some(file));
            self.ledger.append("backup.restore", payload_hash);
        }
        Ok(())
    }
}

#[cfg(unix)]
async fn create_symlink(original: &Path, link: &Path) -> io::Result<()> {
    tokio::fs::symlink(original, link).await
}

#[cfg(windows)]
async fn create_symlink(original: &Path, link: &Path) -> io::Result<()> {
    tokio::fs::symlink_file(original, link).await
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let snap = backup.files[0].1.as_mut().unwrap();
        snap.content = Some(b"tampered-content".to_vec());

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
        let snap = backup.files[0].1.as_mut().unwrap();
        snap.content_hash = Some(Blake3Hash::from_bytes([0x55; 32]));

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
        {
            let mut guard = backup.ledger.0.lock().unwrap();
            let mut entries = guard.entries().to_vec();
            entries[0].entry_hash = Blake3Hash::from_bytes([0xEE; 32]);
            *guard = IntegrityLedger::from_entries_unverified(entries);
        }

        assert!(matches!(
            backup.verify_integrity(),
            Err(IntegrityError::EntryHashMismatch { index: 0, .. })
        ));
        let err = backup.restore().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
