use std::collections::HashMap;
use std::fmt::{self, Write as _};

use saphyr_parser::ScalarStyle;
use serde::{Deserialize, Serialize};

use crate::value::ConfigValue;

use super::offsets::{OffsetIndex, locate_and_format_code_frame};

/// Maximum number of evaluated YAML nodes (including alias expansions) allowed per document.
pub const MAX_EVAL_NODES: usize = 65_536;

/// Maximum recursion depth allowed when traversing or evaluating a YAML syntax tree.
pub const MAX_EVAL_DEPTH: usize = 128;

/// Scalar presentation style tracked in the syntax tree for `seek_expr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum YamlScalarStyle {
    Plain,
    SingleQuoted,
    DoubleQuoted,
    BlockLiteral,
    BlockFolded,
}

impl From<ScalarStyle> for YamlScalarStyle {
    fn from(style: ScalarStyle) -> Self {
        match style {
            ScalarStyle::Plain => YamlScalarStyle::Plain,
            ScalarStyle::SingleQuoted => YamlScalarStyle::SingleQuoted,
            ScalarStyle::DoubleQuoted => YamlScalarStyle::DoubleQuoted,
            ScalarStyle::Literal => YamlScalarStyle::BlockLiteral,
            ScalarStyle::Folded => YamlScalarStyle::BlockFolded,
        }
    }
}

/// Source range in UTF-16 code unit offsets `[start, end)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Utf16Range {
    pub start: usize,
    pub end: usize,
}

/// Parse or alias error with UTF-16 source range and optional formatted location diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YamlError {
    pub message: String,
    pub range: Utf16Range,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub line: Option<usize>,
    #[serde(default)]
    pub column: Option<usize>,
    #[serde(default)]
    pub code_frame: Option<String>,
}

impl YamlError {
    pub fn new(message: impl Into<String>, range: Utf16Range) -> Self {
        Self {
            message: message.into(),
            range,
            filename: None,
            line: None,
            column: None,
            code_frame: None,
        }
    }

    pub(crate) fn populate_location(
        &mut self,
        content: &str,
        lines: &LineCounter,
        offsets: &OffsetIndex,
    ) {
        let (line, column, frame) =
            locate_and_format_code_frame(content, lines, offsets, self.range.start);
        self.line = Some(line);
        self.column = Some(column);
        self.code_frame = Some(frame);
    }
}

impl fmt::Display for YamlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.filename.as_deref(), self.line, self.column) {
            (Some(file), Some(line), Some(col)) => {
                write!(f, "{file}:{line}:{col}: {}", self.message)?;
            }
            (Some(file), Some(line), None) => {
                write!(f, "{file}:{line}: {}", self.message)?;
            }
            (Some(file), None, _) => {
                write!(f, "{file}: {}", self.message)?;
            }
            (None, Some(line), Some(col)) => {
                write!(f, "{line}:{col}: {}", self.message)?;
            }
            (None, Some(line), None) => {
                write!(f, "line {line}: {}", self.message)?;
            }
            (None, None, _) => {
                write!(f, "{}", self.message)?;
            }
        }
        if let Some(frame) = self.code_frame.as_deref()
            && !frame.is_empty()
        {
            write!(f, "\n{frame}")?;
        }
        Ok(())
    }
}

const MAP_INDEX_THRESHOLD: usize = 8;

/// O(1) key-to-entry-index lookup table for `YamlNode::Map`.
///
/// Skipped during serialization and ignored in `PartialEq` so parsed and
/// deserialized syntax trees remain wire-compatible and equal.
#[derive(Debug, Clone, Default)]
pub struct MapKeyIndex(HashMap<String, usize>);

impl PartialEq for MapKeyIndex {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl MapKeyIndex {
    pub(super) fn build(entries: &[(YamlNode, YamlNode)]) -> Self {
        if entries.len() < MAP_INDEX_THRESHOLD {
            return Self(HashMap::new());
        }
        let mut map = HashMap::with_capacity(entries.len());
        for (idx, (k, _)) in entries.iter().enumerate() {
            map.entry(k.scalar_key_string()).or_insert(idx);
        }
        Self(map)
    }

    pub(super) fn get(&self, key: &str) -> Option<usize> {
        self.0.get(key).copied()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

struct StackFmtBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackFmtBuf<N> {
    fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl<const N: usize> fmt::Write for StackFmtBuf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        if self.len + bytes.len() > N {
            return Err(fmt::Error);
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

/// A syntax tree node preserving source ranges, anchors, aliases, and scalar styles.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum YamlNode {
    Scalar {
        value: ConfigValue,
        raw_text: String,
        style: YamlScalarStyle,
        anchor: Option<String>,
        range: Utf16Range,
    },
    Seq {
        items: Vec<YamlNode>,
        raw: bool,
        anchor: Option<String>,
        range: Utf16Range,
    },
    Map {
        entries: Vec<(YamlNode, YamlNode)>,
        #[serde(skip)]
        key_index: MapKeyIndex,
        raw: bool,
        anchor: Option<String>,
        range: Utf16Range,
    },
    Alias {
        name: String,
        range: Utf16Range,
    },
}

impl YamlNode {
    pub fn range(&self) -> Utf16Range {
        match self {
            YamlNode::Scalar { range, .. }
            | YamlNode::Seq { range, .. }
            | YamlNode::Map { range, .. }
            | YamlNode::Alias { range, .. } => *range,
        }
    }

    pub fn anchor(&self) -> Option<&str> {
        match self {
            YamlNode::Scalar { anchor, .. }
            | YamlNode::Seq { anchor, .. }
            | YamlNode::Map { anchor, .. } => anchor.as_deref(),
            YamlNode::Alias { .. } => None,
        }
    }

    pub fn scalar_key_string(&self) -> String {
        match self {
            YamlNode::Scalar {
                value, raw_text, ..
            } => match value {
                ConfigValue::String(s) => s.clone(),
                ConfigValue::Int(i) => i.to_string(),
                ConfigValue::Float(f) => f.to_string(),
                ConfigValue::Bool(b) => b.to_string(),
                ConfigValue::Null => "null".to_string(),
                _ => raw_text.clone(),
            },
            _ => String::new(),
        }
    }

    /// Compare this node's scalar key representation against `target` without
    /// allocating a `String` on the common paths.
    pub fn scalar_key_eq(&self, target: &str) -> bool {
        match self {
            YamlNode::Scalar {
                value, raw_text, ..
            } => match value {
                ConfigValue::String(s) => s == target,
                ConfigValue::Int(i) => {
                    let mut buf = StackFmtBuf::<24>::new();
                    write!(&mut buf, "{i}").is_ok() && buf.as_bytes() == target.as_bytes()
                }
                ConfigValue::Float(f) => {
                    let mut buf = StackFmtBuf::<64>::new();
                    if write!(&mut buf, "{f}").is_ok() {
                        buf.as_bytes() == target.as_bytes()
                    } else {
                        f.to_string() == target
                    }
                }
                ConfigValue::Bool(b) => target == if *b { "true" } else { "false" },
                ConfigValue::Null => target == "null",
                _ => raw_text == target,
            },
            _ => target.is_empty(),
        }
    }
}

pub(super) fn find_map_entry<'a>(
    entries: &'a [(YamlNode, YamlNode)],
    key_index: &MapKeyIndex,
    key: &str,
) -> Option<&'a (YamlNode, YamlNode)> {
    if !key_index.is_empty() {
        return key_index.get(key).and_then(|idx| entries.get(idx));
    }
    entries.iter().find(|(k, _)| k.scalar_key_eq(key))
}

/// Line-start index in UTF-16 code units, matching `yaml`'s `LineCounter`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineCounter {
    /// UTF-16 offset of the start of each 1-based line.
    pub line_starts: Vec<usize>,
}

impl LineCounter {
    pub fn new(content: &str) -> Self {
        let mut line_starts = vec![0usize];
        let mut utf16_offset = 0usize;
        for ch in content.chars() {
            utf16_offset += ch.len_utf16();
            if ch == '\n' {
                line_starts.push(utf16_offset);
            }
        }
        Self { line_starts }
    }

    /// Convert a UTF-16 offset into 1-based `(line, column)`.
    pub fn line_pos(&self, utf16_offset: usize) -> (usize, usize) {
        let idx = match self.line_starts.binary_search(&utf16_offset) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        let line = idx + 1;
        let col = utf16_offset.saturating_sub(self.line_starts[idx]) + 1;
        (line, col)
    }
}

/// Parsed YAML/JSON document with syntax tree, resolved value, line counter, and diagnostics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParsedDocument {
    pub root: Option<YamlNode>,
    pub value: ConfigValue,
    pub lines: LineCounter,
    pub errors: Vec<YamlError>,
}
