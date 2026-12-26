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
}
#[cfg(target_arch = "wasm32")]
impl crate::FsProvider for LocalFs {
  fn capabilities(&self) -> crate::Capabilities {
    Default::default()
  }
  fn supported_ops(&self) -> crate::SupportedOps {
    Default::default()
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod atomic;
#[cfg(not(target_arch = "wasm32"))]
mod confinement;
#[cfg(not(target_arch = "wasm32"))]
pub mod confine {
  pub use super::confinement::{
    ConfineError, canonicalize_best_effort, canonicalize_confined, canonicalize_under_canon_root, ensure_parent, has_traversal_or_abs, non_empty_parent, normalize_confined_rel_path,
    parent_dir_or_dot, read_bounded_bytes, read_bounded_bytes_async, read_bounded_string, read_bounded_string_async, read_bounded_string_display, read_bounded_string_in_dir,
    read_bounded_string_nofollow, resolve_relative_path, write_file_atomic_nofollow,
  };
}
#[cfg(not(target_arch = "wasm32"))]
mod io_util;
#[cfg(not(target_arch = "wasm32"))]
mod ops;
#[cfg(not(target_arch = "wasm32"))]
mod provider;
#[cfg(not(target_arch = "wasm32"))]
#[path = "safe_open.rs"]
mod safe_open_prim;
#[cfg(not(target_arch = "wasm32"))]
pub mod safe_open {
  pub use super::confinement::{
    create_dir_all_leaf_nofollow, create_dir_all_nofollow, is_symlink_io_error, open_dir_leaf_nofollow, open_dir_nofollow, open_file_leaf_nofollow, open_file_nofollow, open_file_nofollow_in,
    open_file_nofollow_in_dir,
  };
  #[cfg(unix)]
  pub use super::safe_open_prim::CapMetadataExt;
  pub use super::safe_open_prim::{
    BoundedReadError, CapDir, PathTarget, SafeOpenOptions, create_dir_all_nofollow as create_dir_all_nofollow_temp, has_trailing_separator, open_ambient_dir, open_dir_step, open_leaf_nofollow_in_dir,
    open_path_nofollow, open_regular_file_in_dir, read_bounded_file_into, split_anchor_comps, walk_dirs_nofollow,
  };
}
#[cfg(not(target_arch = "wasm32"))]
pub mod watcher;

#[cfg(not(target_arch = "wasm32"))]
pub use provider::LocalFs;
