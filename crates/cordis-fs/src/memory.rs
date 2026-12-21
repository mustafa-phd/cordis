//! Pure-Rust in-memory virtual filesystem provider for Cordis.
//!
//! Mirrors `packages/fs/memory/src/index.ts` with zero external runtime dependencies
//! beyond `cordis-fs`, monotonic revision versioning, atomic-on-commit writes, and
//! synchronous watcher notifications. Compiles cleanly on both native and `wasm32`.

mod provider;
mod state;
mod types;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;

pub use provider::MemoryFs;
pub use types::{ClockFn, MemoryTree};
