#![cfg(not(target_arch = "wasm32"))]

mod fs_edge_cases;
mod harness;
mod watch_tests;

use cordis_fs::define_conformance_tests;
use harness::LocalFsHarness;

define_conformance_tests!(local_fs, LocalFsHarness);
