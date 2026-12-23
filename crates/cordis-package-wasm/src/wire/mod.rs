//! `#![no_std]` + `alloc` binary `postcard` wire protocol DTOs, `SERVICE_*` constants,
//! and bounded codec shared by the `cordis-package-wasm` host runtime and `cordis-package-sdk`
//! guest plugins (`cordis:plugin@1.0.0`).

pub mod codec;
pub mod fs;
pub mod services;
