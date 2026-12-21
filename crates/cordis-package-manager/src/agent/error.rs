use std::fmt;

use crate::process::RunError;

/// Error returned when detecting the active package manager fails.
#[derive(Debug)]
pub enum AgentError {
    Io(std::io::Error),
    Manifest(crate::manifest::ManifestError),
    Run(RunError),
    InvalidSpec(String),
    NotFound(String),
    VersionMismatch(String),
    UnsupportedLayout(String),
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => err.fmt(f),
            Self::Manifest(err) => err.fmt(f),
            Self::Run(err) => err.fmt(f),
            Self::InvalidSpec(msg)
            | Self::NotFound(msg)
            | Self::VersionMismatch(msg)
            | Self::UnsupportedLayout(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for AgentError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Manifest(err) => Some(err),
            Self::Run(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for AgentError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<crate::manifest::ManifestError> for AgentError {
    fn from(err: crate::manifest::ManifestError) -> Self {
        Self::Manifest(err)
    }
}

impl From<RunError> for AgentError {
    fn from(err: RunError) -> Self {
        Self::Run(err)
    }
}
