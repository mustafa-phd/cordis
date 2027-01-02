//! Pure-Rust local filesystem provider and symlink-safe confinement layer for Cordis.

#[cfg(target_arch = "wasm32")]
#[derive(Debug, Default, Clone)]
pub struct LocalFs;
#[cfg(target_arch = "wasm32")]
impl LocalFs {
  pub fn new() -> Self {
    Self
  }
  pub fn confined(_root: impl Into<std::path::PathBuf>) -> Self {
    Self
  }
  pub fn with_max_watchers(self, _max: usize) -> Self {
    self
  }
  pub fn max_watchers(&self) -> Option<usize> {
    None
  }
  pub fn with_max_read_bytes(self, _max: u64) -> Self {
    self
  }
  pub fn max_read_bytes(&self) -> Option<u64> {
    None
  }
}
#[cfg(target_arch = "wasm32")]
impl crate::FsProvider for LocalFs {}

#[cfg(not(target_arch = "wasm32"))]
mod atomic;
#[cfg(not(target_arch = "wasm32"))]
mod confinement;
#[cfg(not(target_arch = "wasm32"))]
pub mod confine {
  pub use super::confinement::{
    ConfineError, canonicalize_best_effort, canonicalize_confined, canonicalize_under_canon_root, ensure_parent, has_traversal_or_abs, non_empty_parent, normalize_confined_rel_path,
    parent_dir_or_dot, read_bounded_bytes, read_bounded_string, read_bounded_string_async, read_bounded_string_display, read_bounded_string_in_dir, read_bounded_string_nofollow,
    resolve_relative_path, write_file_atomic_nofollow,
  };
}
#[cfg(not(target_arch = "wasm32"))]
mod io_util;
#[cfg(target_os = "linux")]
mod linux_inotify;
#[cfg(not(target_arch = "wasm32"))]
mod ops;
#[cfg(not(target_arch = "wasm32"))]
mod path_trie;
#[cfg(not(target_arch = "wasm32"))]
mod provider;
#[cfg(not(target_arch = "wasm32"))]
std::thread_local! {
  static IN_WATCH_BLOCKING_OFFLOAD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn in_watch_blocking_offload() -> bool {
  IN_WATCH_BLOCKING_OFFLOAD.with(std::cell::Cell::get)
}
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn with_watch_blocking_offload<R>(f: impl FnOnce() -> R) -> R {
  struct Reset(bool);
  impl Drop for Reset {
    fn drop(&mut self) {
      IN_WATCH_BLOCKING_OFFLOAD.with(|flag| flag.set(self.0));
    }
  }
  let prev = IN_WATCH_BLOCKING_OFFLOAD.with(|flag| flag.replace(true));
  let _guard = Reset(prev);
  f()
}
#[cfg(not(target_arch = "wasm32"))]
pub mod safe_open {
  pub use super::confinement::{
    create_dir_all_leaf_nofollow, create_dir_all_nofollow, is_symlink_io_error, open_dir_leaf_nofollow, open_dir_nofollow, open_file_leaf_nofollow, open_file_nofollow, open_file_nofollow_in,
    open_file_nofollow_in_dir,
  };
  #[cfg(unix)]
  pub use cordis_integrity::fs_confinement::CapMetadataExt;
  pub use cordis_integrity::fs_confinement::{
    BoundedReadError, CapDir, PathTarget, SafeOpenOptions, create_dir_all_nofollow as create_dir_all_nofollow_temp, has_trailing_separator, open_ambient_dir, open_dir_step, open_leaf_nofollow_in_dir,
    open_path_nofollow, open_regular_file_in_dir, read_bounded_file_into, rename_noreplace, split_anchor_comps, sweep_temp_files, sync_dir, walk_dirs_nofollow,
  };
}
#[cfg(not(target_arch = "wasm32"))]
mod spooled;
#[cfg(not(target_arch = "wasm32"))]
pub mod watcher;

#[cfg(not(target_arch = "wasm32"))]
pub use provider::LocalFs;
#[cfg(not(target_arch = "wasm32"))]
pub use spooled::{SpooledData, SpooledTempFile};
