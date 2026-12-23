use std::sync::Arc;

use cordis_fs::local::LocalFs;
use cordis_fs::{BoxFuture, Fs};
use url::Url;

use crate::common::TempDir;
use crate::common::conformance::{ConformanceCapabilities, ConformanceConditional, ConformanceFixture, ConformanceHarness};

mod fs_edge_cases;
mod watch_tests;

struct LocalFsHarness;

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

define_conformance_tests!(local_fs, LocalFsHarness);
