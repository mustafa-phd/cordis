//! Virtual filesystem routing service, mount table, staged write pipeline, and copy orchestration.

mod copy;
mod copy_limiter;
mod mount;
mod ops;
mod policy;
mod service;
mod watch;
mod write_pipeline;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests_copy;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests_local_policy;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests_policy;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests_routing_and_write;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests_watch_walk;

pub use mount::MountGuard;
pub use service::Fs;

pub(crate) use mount::{FsOp, Mount};
pub(crate) use policy::{
    append_encoded_segments, canonicalize_for_policy, is_root_path, split_parent_leaf,
};
