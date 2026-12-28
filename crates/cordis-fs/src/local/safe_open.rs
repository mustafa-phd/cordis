//! Re-exports of shared `cap-std` symlink-safe confinement primitives from [`cordis_integrity::fs_confinement`].

#[cfg(unix)]
pub use cordis_integrity::fs_confinement::CapMetadataExt;
pub use cordis_integrity::fs_confinement::{
  BoundedReadError, CapDir, PathTarget, SafeOpenOptions, TempFileGuard, create_dir_all_nofollow, create_temp_file, has_trailing_separator, is_eloop, open_ambient_dir, open_ambient_nofollow,
  open_dir_step, open_leaf_nofollow_in_dir, open_path_nofollow, open_regular_file_in_dir, read_bounded_file_into, split_anchor_comps, sync_dir, walk_dirs_nofollow, walk_dirs_nofollow_ref,
};
