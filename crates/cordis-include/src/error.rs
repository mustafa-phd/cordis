use std::fmt;

use cordis_core::integrity::IntegrityError;
use cordis_core::{AggregateError, CoreError};
use cordis_fs::FsError;
use cordis_spec::PathSegment;
use serde::{Deserialize, Serialize};

use crate::interpolate::InterpolationIssue;
use crate::yaml::YamlError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceLocation {
    pub filename: String,
    pub line: usize,
    pub column: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticWarning {
    pub format: String,
    pub args: Vec<String>,
}

impl DiagnosticWarning {
    pub fn new(format: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            format: format.into(),
            args,
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostError {
    pub code: String,
    pub message: String,
    pub location: Option<SourceLocation>,
}
impl HostError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            location: None,
        }
    }
}
impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}
impl std::error::Error for HostError {}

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
impl fmt::Display for LoadReconcileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (label, items): (&str, Vec<String>) = match self {
            Self::Yaml(e) => ("YAML", e.iter().map(ToString::to_string).collect()),
            Self::EnvInterpolation(i) => (
                "env interpolation",
                i.iter()
                    .map(|x| format!("{}: {}", fmt_path(&x.path), x.message))
                    .collect(),
            ),
            Self::Host(e) => return write!(f, "host error: {e}"),
        };
        match items.as_slice() {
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
}

impl std::error::Error for LoadReconcileError {}

macro_rules! define_include_errors {
    ($($var:ident $(($ty:ty))? => |$v:ident| $fmt:expr),* $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        pub enum IncludeErrorKind { $($var),* }
        #[derive(Debug)]
        pub enum IncludeError { $($var $(($ty))?),* }
        impl IncludeError {
            #[must_use]
            pub const fn kind(&self) -> IncludeErrorKind {
                match self { $(define_include_errors!(@pat $var $(($ty))?) => IncludeErrorKind::$var),* }
            }
        }
        impl fmt::Display for IncludeError {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self { $(define_include_errors!(@bind $var $(($ty))? => $v) => write!(f, "{}", $fmt)),* }
            }
        }
    };
    (@pat $var:ident ($ty:ty)) => { Self::$var(_) };
    (@pat $var:ident) => { Self::$var };
    (@bind $var:ident ($ty:ty) => $v:ident) => { Self::$var($v) };
    (@bind $var:ident => $v:ident) => { Self::$var };
}

define_include_errors!(
    UnsupportedExtension(String) => |p| format!("unsupported config file extension: {p}"),
    Fs(FsError) => |e| format!("fs error: {e}"),
    LoadReconcile(LoadReconcileError) => |e| format!("config load/reconcile error: {e}"),
    Host(HostError) => |e| format!("host error: {e}"),
    Core(CoreError) => |e| format!("core error: {e}"),
    Aggregate(AggregateError) => |e| format!("{e}"),
    NotFound(String) => |p| format!("config file not found: {p}"),
    StaleWrite => |_u| "config file changed before atomic rename",
    InvalidConfig(String) => |m| format!("invalid config: {m}"),
    Integrity(IntegrityError) => |e| format!("integrity error: {e}"),
);

impl std::error::Error for IncludeError {}

macro_rules! impl_from_err {
    ($dst:ty; $($ty:ty => $var:ident),* $(,)?) => {
        $(impl From<$ty> for $dst { fn from(err: $ty) -> Self { Self::$var(err) } })*
    };
}
impl_from_err!(LoadReconcileError; Vec<YamlError> => Yaml, HostError => Host);
impl_from_err!(IncludeError; FsError => Fs, LoadReconcileError => LoadReconcile, HostError => Host, CoreError => Core, AggregateError => Aggregate, IntegrityError => Integrity);
