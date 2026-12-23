#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

#[path = "../common/conformance.rs"]
#[macro_use]
mod conformance;
mod fs_edge_cases;
mod harness;
#[path = "../common/temp_dir.rs"]
mod temp_dir;
mod watch_tests;

use harness::LocalFsHarness;

define_conformance_tests!(local_fs, LocalFsHarness);
