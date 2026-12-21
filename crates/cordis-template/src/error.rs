//! Structured diagnostics and error types for `cordis-template`.

use std::fmt;

use cordis_core::integrity::IntegrityError;
use serde::{Deserialize, Serialize};

/// 1-based source location for parser, compiler, and VM diagnostics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SourceSpan {
    /// 1-based line number.
    pub line: usize,
    /// 1-based column number (byte/char offset on the line).
    pub column: usize,
    /// 0-based byte offset in the input source.
    pub offset: usize,
}

impl SourceSpan {
    /// Creates a new [`SourceSpan`].
    #[inline]
    pub const fn new(line: usize, column: usize, offset: usize) -> Self {
        Self {
            line,
            column,
            offset,
        }
    }

    /// Computes the 1-based line and column for a byte `offset` in `source`.
    pub fn from_offset(source: &str, offset: usize) -> Self {
        let clamped = offset.min(source.len());
        let mut line = 1usize;
        let mut col = 1usize;
        for &b in &source.as_bytes()[..clamped] {
            if b == b'\n' {
                line += 1;
                col = 1;
            } else {
                col += 1;
            }
        }
        Self {
            line,
            column: col,
            offset: clamped,
        }
    }
}

impl fmt::Display for SourceSpan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.line, self.column)
    }
}

/// Precomputed line-start byte offsets for O(log L) [`SourceSpan`] resolution.
///
/// Produces bit-for-bit identical `(line, column, offset)` results to
/// [`SourceSpan::from_offset`] without rescanning from byte 0 on each lookup.
#[derive(Debug, Clone)]
pub(crate) struct LineIndex {
    line_starts: Vec<usize>,
    source_len: usize,
}

impl LineIndex {
    /// Builds a [`LineIndex`] over `source` in a single O(N) byte scan.
    pub(crate) fn new(source: &str) -> Self {
        let bytes = source.as_bytes();
        let mut line_starts = Vec::with_capacity(bytes.len() / 32 + 1);
        line_starts.push(0);
        for (i, &b) in bytes.iter().enumerate() {
            if b == b'\n' {
                line_starts.push(i + 1);
            }
        }
        Self {
            line_starts,
            source_len: bytes.len(),
        }
    }

    /// Resolves a byte `offset` to a 1-based [`SourceSpan`] in O(log L) time.
    #[inline]
    pub(crate) fn span_at(&self, offset: usize) -> SourceSpan {
        let clamped = offset.min(self.source_len);
        let line_idx = self
            .line_starts
            .partition_point(|&start| start <= clamped)
            .saturating_sub(1);
        let line_start = self.line_starts[line_idx];
        SourceSpan {
            line: line_idx + 1,
            column: (clamped - line_start) + 1,
            offset: clamped,
        }
    }
}

/// Specific runtime limit or execution error produced by the frontmatter bytecode VM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VmErrorKind {
    /// Instruction fuel counter reached zero.
    FuelExhausted { limit: u64 },
    /// Expression, call, or control-flow nesting depth exceeded.
    DepthExceeded { limit: usize },
    /// Loop iteration count exceeded the configured cap.
    LoopLimitExceeded { limit: usize },
    /// Container or string allocation cap exceeded.
    AllocationLimitExceeded { limit: usize },
    /// Attempted to call a host function not present in the allowlist.
    UnknownHostFunction(String),
    /// Host function callback returned an error.
    HostCallFailed(String),
    /// Type mismatch during an operation (e.g. arithmetic on non-numbers).
    TypeMismatch(String),
    /// Division or modulo by zero.
    DivisionByZero,
    /// Attempted to reassign an immutable `const` binding.
    ConstReassignment(String),
    /// Reference to an undeclared variable.
    UndefinedVariable(String),
    /// Invalid bytecode or out-of-bounds slot/constant index.
    InvalidBytecode(String),
}

impl fmt::Display for VmErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FuelExhausted { limit } => {
                write!(f, "instruction fuel exhausted (limit: {limit})")
            }
            Self::DepthExceeded { limit } => {
                write!(f, "maximum nesting depth exceeded (limit: {limit})")
            }
            Self::LoopLimitExceeded { limit } => {
                write!(f, "maximum loop iterations exceeded (limit: {limit})")
            }
            Self::AllocationLimitExceeded { limit } => {
                write!(f, "maximum allocation budget exceeded (limit: {limit})")
            }
            Self::UnknownHostFunction(name) => {
                write!(f, "host function `{name}` is not allowlisted")
            }
            Self::HostCallFailed(msg) => write!(f, "host call failed: {msg}"),
            Self::TypeMismatch(msg) => write!(f, "type mismatch: {msg}"),
            Self::DivisionByZero => f.write_str("division or modulo by zero"),
            Self::ConstReassignment(name) => {
                write!(f, "cannot reassign immutable const binding `{name}`")
            }
            Self::UndefinedVariable(name) => write!(f, "undefined variable `{name}`"),
            Self::InvalidBytecode(msg) => write!(f, "invalid bytecode: {msg}"),
        }
    }
}

/// Unified error type for parsing, compilation, VM execution, rendering, caching, and integrity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateError {
    /// Syntax or delimiter error during frontmatter/HTML parsing.
    Parse {
        /// Diagnostic message.
        message: String,
        /// Location where the error occurred.
        span: SourceSpan,
    },
    /// Compilation error (e.g. invalid expression, unknown slot, duplicate prop).
    Compile {
        /// Diagnostic message.
        message: String,
        /// Location where the error occurred.
        span: SourceSpan,
    },
    /// Runtime error from the frontmatter bytecode VM.
    Vm {
        /// Specific VM failure category.
        kind: VmErrorKind,
        /// Location of the instruction that failed.
        span: SourceSpan,
    },
    /// Error during component or stream rendering.
    Render(String),
    /// Cache lookup, registration, or invalidation error.
    Cache(String),
    /// Cryptographic verification or ledger error.
    Integrity(IntegrityError),
    /// Binary `postcard` serialization or deserialization error.
    Codec(String),
}

impl TemplateError {
    /// Constructs a parse diagnostic at `span`.
    #[inline]
    pub fn parse(message: impl Into<String>, span: SourceSpan) -> Self {
        Self::Parse {
            message: message.into(),
            span,
        }
    }

    /// Constructs a compile diagnostic at `span`.
    #[inline]
    pub fn compile(message: impl Into<String>, span: SourceSpan) -> Self {
        Self::Compile {
            message: message.into(),
            span,
        }
    }

    /// Constructs a VM diagnostic at `span`.
    #[inline]
    pub fn vm(kind: VmErrorKind, span: SourceSpan) -> Self {
        Self::Vm { kind, span }
    }

    /// Returns the source span if this error carries one.
    #[inline]
    pub const fn span(&self) -> Option<SourceSpan> {
        match self {
            Self::Parse { span, .. } | Self::Compile { span, .. } | Self::Vm { span, .. } => {
                Some(*span)
            }
            Self::Render(_) | Self::Cache(_) | Self::Integrity(_) | Self::Codec(_) => None,
        }
    }
}

impl fmt::Display for TemplateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse { message, span } => write!(f, "template parse error at {span}: {message}"),
            Self::Compile { message, span } => {
                write!(f, "template compile error at {span}: {message}")
            }
            Self::Vm { kind, span } => write!(f, "template VM error at {span}: {kind}"),
            Self::Render(msg) => write!(f, "template render error: {msg}"),
            Self::Cache(msg) => write!(f, "template cache error: {msg}"),
            Self::Integrity(err) => write!(f, "template integrity error: {err}"),
            Self::Codec(msg) => write!(f, "template codec error: {msg}"),
        }
    }
}

impl std::error::Error for TemplateError {}

impl From<IntegrityError> for TemplateError {
    fn from(err: IntegrityError) -> Self {
        Self::Integrity(err)
    }
}

impl From<postcard::Error> for TemplateError {
    fn from(err: postcard::Error) -> Self {
        Self::Codec(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_index_matches_source_span_from_offset_exactly() {
        let cases = [
            "",
            "single line",
            "line1\nline2\nline3",
            "line1\r\nline2\r\nline3\r\n",
            "\n\n\n",
            "\u{FEFF}bom\nline2\némoji🦀\nend",
        ];
        for src in cases {
            let idx = LineIndex::new(src);
            for offset in 0..=src.len() + 2 {
                if offset <= src.len() && !src.is_char_boundary(offset) {
                    continue;
                }
                assert_eq!(
                    idx.span_at(offset),
                    SourceSpan::from_offset(src, offset),
                    "mismatch for src={src:?} at offset={offset}"
                );
            }
        }
    }
}
