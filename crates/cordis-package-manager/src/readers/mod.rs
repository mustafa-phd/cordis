//! Native lockfile and install-state readers for npm, pnpm, Yarn Classic, and Yarn Berry.

pub mod npm;
pub mod pnpm;
pub mod yarn_berry;
pub mod yarn_classic;

use std::fmt;

/// Error returned while reading an install state from lockfiles or metadata.
#[derive(Debug)]
pub enum ReaderError {
    Io(std::io::Error),
    Json(crate::json::JsonError),
    Yaml(crate::yaml::YamlParseError),
    V8(crate::v8_decode::V8DecodeError),
    Unsupported(String),
}

impl fmt::Display for ReaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => err.fmt(f),
            Self::Json(err) => write!(f, "JSON parse error: {err}"),
            Self::Yaml(err) => err.fmt(f),
            Self::V8(err) => err.fmt(f),
            Self::Unsupported(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for ReaderError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Json(err) => Some(err),
            Self::Yaml(err) => Some(err),
            Self::V8(err) => Some(err),
            Self::Unsupported(_) => None,
        }
    }
}

impl From<std::io::Error> for ReaderError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<crate::json::JsonError> for ReaderError {
    fn from(err: crate::json::JsonError) -> Self {
        Self::Json(err)
    }
}

impl From<crate::yaml::YamlParseError> for ReaderError {
    fn from(err: crate::yaml::YamlParseError) -> Self {
        Self::Yaml(err)
    }
}

impl From<crate::v8_decode::V8DecodeError> for ReaderError {
    fn from(err: crate::v8_decode::V8DecodeError) -> Self {
        Self::V8(err)
    }
}

pub use npm::read_npm_state;
pub use pnpm::{read_pnpm_hoisted_state, read_pnpm_isolated_state, PNPM_ISOLATED_VERSIONS};
pub use yarn_berry::{
    read_yarn_berry_hoisted_state, read_yarn_berry_isolated_state, YARN_PNPM_LINKER_VERSIONS,
};
pub use yarn_classic::read_yarn_classic_state;
