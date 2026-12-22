use std::fmt;

use cordis_core::integrity::IntegrityError;
use cordis_core::{AggregateError, CoreError};
use cordis_fs::FsError;
use cordis_spec::{HostError, PathSegment};
use serde::{Deserialize, Serialize};

use crate::interpolate::InterpolationIssue;
use crate::yaml::YamlError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoadReconcileError {
    Yaml(Vec<YamlError>),
    EnvInterpolation(Vec<InterpolationIssue>),
    Host(HostError),
}

fn fmt_path(path: &[PathSegment]) -> String {
    path.iter().fold(String::from("$"), |mut out, s| {
        match s {
            PathSegment::Key(k) => out.push_str(&format!(".{k}")),
            PathSegment::Index(i) => out.push_str(&format!("[{i}]")),
        }
        out
    })
}

fn fmt_list(f: &mut fmt::Formatter<'_>, label: &str, items: &[String]) -> fmt::Result {
    match items {
        [] => write!(f, "{label} error"),
        [one] => f.write_str(one),
        many => {
            write!(f, "Found {} {label} errors:", many.len())?;
            for item in many {
                write!(f, "\n  - {item}")?;
            }
            Ok(())
        }
    }
}

impl fmt::Display for LoadReconcileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Yaml(errs) => {
                let items: Vec<String> = errs.iter().map(ToString::to_string).collect();
                fmt_list(f, "YAML", &items)
            }
            Self::EnvInterpolation(issues) => {
                let items: Vec<String> = issues
                    .iter()
                    .map(|i| format!("{}: {}", fmt_path(&i.path), i.message))
                    .collect();
                fmt_list(f, "env interpolation", &items)
            }
            Self::Host(e) => write!(f, "host error: {e}"),
        }
    }
}

impl std::error::Error for LoadReconcileError {}
impl From<Vec<YamlError>> for LoadReconcileError {
    fn from(e: Vec<YamlError>) -> Self {
        Self::Yaml(e)
    }
}
impl From<HostError> for LoadReconcileError {
    fn from(e: HostError) -> Self {
        Self::Host(e)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IncludeErrorKind {
    UnsupportedExtension,
    Fs,
    LoadReconcile,
    Host,
    Core,
    Aggregate,
    NotFound,
    StaleWrite,
    InvalidConfig,
    Integrity,
}

#[derive(Debug)]
pub enum IncludeError {
    UnsupportedExtension(String),
    Fs(FsError),
    LoadReconcile(LoadReconcileError),
    Host(HostError),
    Core(CoreError),
    Aggregate(AggregateError),
    NotFound(String),
    StaleWrite,
    InvalidConfig(String),
    Integrity(IntegrityError),
}

impl IncludeError {
    #[must_use]
    pub const fn kind(&self) -> IncludeErrorKind {
        match self {
            Self::UnsupportedExtension(_) => IncludeErrorKind::UnsupportedExtension,
            Self::Fs(_) => IncludeErrorKind::Fs,
            Self::LoadReconcile(_) => IncludeErrorKind::LoadReconcile,
            Self::Host(_) => IncludeErrorKind::Host,
            Self::Core(_) => IncludeErrorKind::Core,
            Self::Aggregate(_) => IncludeErrorKind::Aggregate,
            Self::NotFound(_) => IncludeErrorKind::NotFound,
            Self::StaleWrite => IncludeErrorKind::StaleWrite,
            Self::InvalidConfig(_) => IncludeErrorKind::InvalidConfig,
            Self::Integrity(_) => IncludeErrorKind::Integrity,
        }
    }
}

impl fmt::Display for IncludeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedExtension(p) => write!(f, "unsupported config file extension: {p}"),
            Self::Fs(e) => write!(f, "fs error: {e}"),
            Self::LoadReconcile(e) => write!(f, "config load/reconcile error: {e}"),
            Self::Host(e) => write!(f, "host error: {e}"),
            Self::Core(e) => write!(f, "core error: {e}"),
            Self::Aggregate(e) => write!(f, "{e}"),
            Self::NotFound(p) => write!(f, "config file not found: {p}"),
            Self::StaleWrite => f.write_str("config file changed before atomic rename"),
            Self::InvalidConfig(m) => write!(f, "invalid config: {m}"),
            Self::Integrity(e) => write!(f, "integrity error: {e}"),
        }
    }
}

impl std::error::Error for IncludeError {}

macro_rules! impl_from_err {
    ($($ty:ty => $var:ident),* $(,)?) => {
        $(impl From<$ty> for IncludeError { fn from(err: $ty) -> Self { Self::$var(err) } })*
    };
}
impl_from_err!(FsError => Fs, LoadReconcileError => LoadReconcile, HostError => Host, CoreError => Core, AggregateError => Aggregate, IntegrityError => Integrity);
