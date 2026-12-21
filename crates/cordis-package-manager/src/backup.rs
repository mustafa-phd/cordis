//! Transactional file backup with symlink preservation, Unix file-mode restoration,
//! and atomic temp-file renames.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::io::AsyncWriteExt;

use crate::files::{is_missing, realpath, resolve_path};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
struct Snapshot {
    link: Option<PathBuf>,
    /// Absent for a dangling symlink.
    content: Option<Vec<u8>>,
    #[cfg(unix)]
    mode: Option<u32>,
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

            Ok(Some(Snapshot {
                link,
                content: Some(content),
                #[cfg(unix)]
                mode,
            }))
        }
        Err(err) if link.is_some() && is_missing(&err) => Ok(Some(Snapshot {
            link,
            content: None,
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

/// Snapshot of a set of project files that can be atomically restored on failure.
#[derive(Debug, Clone)]
pub struct FileBackup {
    files: Vec<(PathBuf, Option<Snapshot>)>,
}

impl FileBackup {
    /// Capture a snapshot of every path in `paths`.
    pub async fn create<I, P>(paths: I) -> io::Result<Self>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        let mut files = Vec::new();
        for p in paths {
            let path = p.as_ref().to_path_buf();
            let snap = snapshot(&path).await?;
            files.push((path, snap));
        }
        Ok(Self { files })
    }

    /// Restore all snapshotted files, symlinks, and Unix permissions atomically.
    pub async fn restore(&self) -> io::Result<()> {
        for (path, entry) in &self.files {
            let Some(file) = entry else {
                remove_if_exists(path).await?;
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
                continue;
            };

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
}
