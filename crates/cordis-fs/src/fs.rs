//! Virtual filesystem routing service, mount table, staged write pipeline, and copy orchestration.

mod copy;
mod copy_limiter;
mod mount;
mod ops;
mod policy;
mod service;
mod watch;
mod write_pipeline;

pub use mount::MountGuard;
pub use service::Fs;

#[doc(hidden)]
pub use copy::{COPY_DIRECTORY_CONCURRENCY, MAX_COPY_DEPTH};
#[doc(hidden)]
pub use copy_limiter::{CopyAcquireFuture, CopyLimiter, CopyPermit};
#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub use policy::canonicalize_local_watch_url;
#[doc(hidden)]
pub use policy::split_parent_leaf;

pub(crate) use mount::{FsOp, Mount};
#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
pub(crate) use policy::current_local_confinement;
pub(crate) use policy::{append_encoded_segments, canonicalize_for_policy, is_root_path};
