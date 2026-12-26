#![forbid(unsafe_code)]

#[path = "suite/async_io.rs"]
mod async_io;
#[path = "suite/common.rs"]
mod common;
#[cfg(feature = "local")]
#[path = "../../../tests/common_temp_dir.rs"]
mod common_temp_dir;
#[path = "suite/core_memory.rs"]
mod core_memory;
#[cfg(feature = "local")]
#[path = "suite/local_and_security.rs"]
mod local_and_security;
