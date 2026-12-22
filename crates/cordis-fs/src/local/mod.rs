//! Pure-Rust local filesystem provider for Cordis.
//!
//! On native targets (`cfg(not(target_arch = "wasm32"))`), [`LocalFs`] implements
//! [`cordis_fs::FsProvider`] on `tokio::fs` and `notify`.
//! On `wasm32`, this crate compiles cleanly with a minimal stub so workspace-wide
//! `wasm32-unknown-unknown` builds succeed without native OS dependencies.

#[cfg(not(target_arch = "wasm32"))]
pub mod error;
#[cfg(not(target_arch = "wasm32"))]
mod provider;
#[cfg(not(target_arch = "wasm32"))]
mod sys;
#[cfg(not(target_arch = "wasm32"))]
pub mod watcher;

#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub use provider::{CHUNK_SIZE, read_dir_batch, read_regular_chunk};
#[cfg(not(target_arch = "wasm32"))]
pub use provider::{LocalFs, MAX_LINKS};

#[cfg(target_arch = "wasm32")]
mod wasm_stub {
    use crate::{Capabilities, FsProvider, SupportedOps};

    /// Stub local filesystem provider on `wasm32` targets where no native OS filesystem exists.
    #[derive(Debug, Default, Clone)]
    pub struct LocalFs;

    impl LocalFs {
        /// Create a new [`LocalFs`] stub.
        pub fn new() -> Self {
            Self
        }
    }

    impl FsProvider for LocalFs {
        fn capabilities(&self) -> Capabilities {
            Capabilities::default()
        }

        fn supported_ops(&self) -> SupportedOps {
            SupportedOps::default()
        }
    }
}

#[cfg(target_arch = "wasm32")]
pub use wasm_stub::LocalFs;
