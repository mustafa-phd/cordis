use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_fs::conformance::{
    ConformanceCapabilities, ConformanceConditional, ConformanceFixture, ConformanceHarness,
};
use cordis_fs::local::LocalFs;
use cordis_fs::{BoxFuture, Fs};
use url::Url;

static DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new(prefix: &str) -> Self {
        let id = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("cordis-fs-local-{prefix}-{pid}-{id}"));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn url(&self, rel: &str) -> Url {
        let mut base = Url::from_directory_path(&self.path).expect("dir URL");
        if rel.is_empty() {
            return base;
        }
        base = base.join(rel).expect("join rel URL");
        base
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

pub struct LocalFsHarness;

impl ConformanceHarness for LocalFsHarness {
    fn setup(&self) -> BoxFuture<'_, ConformanceFixture> {
        Box::pin(async {
            let dir = TempDir::new("conf");
            let base = Url::from_directory_path(dir.path()).expect("base dir URL");
            let fs = Fs::new();
            fs.mount("file:", Arc::new(LocalFs::new()))
                .unwrap()
                .detach();
            ConformanceFixture::new(
                fs,
                base,
                ConformanceCapabilities {
                    symlink: true,
                    exclusive: true,
                    atomic: true,
                    conditional: ConformanceConditional {
                        stat: true,
                        read: true,
                        write: true,
                        atomic_write: true,
                    },
                    windows: cfg!(windows),
                },
            )
            .with_teardown(move || {
                drop(dir);
            })
        })
    }
}
