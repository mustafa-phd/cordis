//! Streaming directory traversal and zero-regex glob matching for [`crate::Fs`] and [`crate::DirRef`].

mod options;
mod prefix;
mod walker;

pub use options::{
    DEFAULT_MAX_DEPTH, DEFAULT_MAX_ENTRIES, GlobOptions, WalkEntry, WalkOptions, WalkStream,
};

pub(crate) use walker::{start_glob, start_walk};
