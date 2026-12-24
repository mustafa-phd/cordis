#![forbid(unsafe_code)]

#[cfg(feature = "local")]
#[path = "suite/common.rs"]
mod common;
#[path = "suite/core_memory.rs"]
mod core_memory;
#[cfg(feature = "local")]
#[path = "suite/local_and_security.rs"]
mod local_and_security;
