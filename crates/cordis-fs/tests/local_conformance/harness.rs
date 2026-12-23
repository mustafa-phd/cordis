use std::path::Path;
use std::sync::Arc;

use crate::conformance::{ConformanceCapabilities, ConformanceConditional, ConformanceFixture, ConformanceHarness};
use cordis_fs::local::LocalFs;
use cordis_fs::{BoxFuture, Fs};
use url::Url;

pub struct TempDir(crate::temp_dir::TempDir);

impl TempDir {
  pub fn new(prefix: &str) -> Self {
    Self(crate::temp_dir::TempDir::new(prefix))
  }

  pub fn path(&self) -> &Path {
    self.0.path()
  }

  pub fn url(&self, rel: &str) -> Url {
    let mut base = Url::from_directory_path(self.path()).expect("dir URL");
    if rel.is_empty() {
      return base;
    }
    base = base.join(rel).expect("join rel URL");
    base
  }
}

pub struct LocalFsHarness;

impl ConformanceHarness for LocalFsHarness {
  fn setup(&self) -> BoxFuture<'_, ConformanceFixture> {
    Box::pin(async {
      let dir = TempDir::new("conf");
      let base = Url::from_directory_path(dir.path()).expect("base dir URL");
      let fs = Fs::new();
      fs.mount("file:", Arc::new(LocalFs::new())).unwrap().detach();
      ConformanceFixture::new(
        fs,
        base,
        ConformanceCapabilities {
          symlink: true,
          exclusive: true,
          atomic: true,
          conditional: ConformanceConditional { stat: true, read: true, write: true, atomic_write: true },
          windows: cfg!(windows),
        },
      )
      .with_teardown(move || {
        drop(dir);
      })
    })
  }
}
