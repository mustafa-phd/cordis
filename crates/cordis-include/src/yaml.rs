use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt::{self, Write as _};

use saphyr_parser::{Event, Parser, ScalarStyle, Span};
use serde::{Deserialize, Serialize};

use cordis_spec::value::{ConfigValue, PathSegment};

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
    fn build(entries: &[(YamlNode, YamlNode)]) -> Self {
        if entries.len() < MAP_INDEX_THRESHOLD {
            return Self(HashMap::new());
        }
        let mut map = HashMap::with_capacity(entries.len());
        for (idx, (k, _)) in entries.iter().enumerate() {
            map.entry(k.scalar_key_string()).or_insert(idx);
        }
        Self(map)
    }

    #[inline]
    fn get(&self, key: &str) -> Option<usize> {
        self.0.get(key).copied()
    }

    #[inline]
    fn is_empty(&self) -> bool {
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
    #[inline]
    pub fn range(&self) -> Utf16Range {
        match self {
            YamlNode::Scalar { range, .. }
            | YamlNode::Seq { range, .. }
            | YamlNode::Map { range, .. }
            | YamlNode::Alias { range, .. } => *range,
        }
    }

    #[inline]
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
    #[inline]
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

#[inline]
fn find_map_entry<'a>(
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
        let mut line_starts = Vec::with_capacity((content.len() / 24) + 2);
        line_starts.push(0);
        if content.is_ascii() {
            for (idx, &b) in content.as_bytes().iter().enumerate() {
                if b == b'\n' {
                    line_starts.push(idx + 1);
                }
            }
            return Self { line_starts };
        }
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
    #[inline]
    pub fn line_pos(&self, utf16_offset: usize) -> (usize, usize) {
        if self.line_starts.is_empty() {
            return (1, utf16_offset.saturating_add(1));
        }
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

/// Helper to convert char index -> UTF-16 code unit offset and UTF-8 byte offset.
#[derive(Debug, Clone)]
pub enum OffsetIndex {
    Ascii {
        len: usize,
    },
    Utf8 {
        char_to_utf16: Vec<usize>,
        char_to_byte: Vec<usize>,
    },
}

impl OffsetIndex {
    #[cfg(test)]
    fn new(content: &str) -> Self {
        Self::build_with_lines(content).1
    }

    fn build_with_lines(content: &str) -> (LineCounter, Self) {
        let mut line_starts = Vec::with_capacity((content.len() / 24) + 2);
        line_starts.push(0);
        if content.is_ascii() {
            for (idx, &b) in content.as_bytes().iter().enumerate() {
                if b == b'\n' {
                    line_starts.push(idx + 1);
                }
            }
            return (
                LineCounter { line_starts },
                Self::Ascii { len: content.len() },
            );
        }
        let mut char_to_utf16 = Vec::with_capacity(content.len() + 1);
        let mut char_to_byte = Vec::with_capacity(content.len() + 1);
        let mut utf16 = 0usize;
        for (byte_idx, ch) in content.char_indices() {
            char_to_utf16.push(utf16);
            char_to_byte.push(byte_idx);
            utf16 += ch.len_utf16();
            if ch == '\n' {
                line_starts.push(utf16);
            }
        }
        char_to_utf16.push(utf16);
        char_to_byte.push(content.len());
        (
            LineCounter { line_starts },
            Self::Utf8 {
                char_to_utf16,
                char_to_byte,
            },
        )
    }

    #[inline]
    fn utf16_len(&self) -> usize {
        match self {
            Self::Ascii { len } => *len,
            Self::Utf8 { char_to_utf16, .. } => *char_to_utf16.last().unwrap_or(&0),
        }
    }

    #[inline]
    fn utf16_of_char(&self, char_idx: usize) -> usize {
        match self {
            Self::Ascii { len } => char_idx.min(*len),
            Self::Utf8 { char_to_utf16, .. } => char_to_utf16
                .get(char_idx)
                .copied()
                .unwrap_or_else(|| self.utf16_len()),
        }
    }

    #[inline]
    fn byte_of_char(&self, char_idx: usize) -> usize {
        match self {
            Self::Ascii { len } => char_idx.min(*len),
            Self::Utf8 { char_to_byte, .. } => char_to_byte
                .get(char_idx)
                .copied()
                .unwrap_or_else(|| *char_to_byte.last().unwrap_or(&0)),
        }
    }

    #[inline]
    fn utf16_of_byte(&self, byte_idx: usize) -> usize {
        match self {
            Self::Ascii { len } => byte_idx.min(*len),
            Self::Utf8 {
                char_to_utf16,
                char_to_byte,
            } => match char_to_byte.binary_search(&byte_idx) {
                Ok(char_idx) => char_to_utf16.get(char_idx).copied().unwrap_or(0),
                Err(insert_idx) => {
                    if insert_idx >= char_to_utf16.len() {
                        self.utf16_len()
                    } else {
                        char_to_utf16
                            .get(insert_idx.saturating_sub(1))
                            .copied()
                            .unwrap_or(0)
                    }
                }
            },
        }
    }

    #[inline]
    fn byte_of_utf16(&self, utf16_offset: usize) -> usize {
        match self {
            Self::Ascii { len } => utf16_offset.min(*len),
            Self::Utf8 {
                char_to_utf16,
                char_to_byte,
            } => {
                let clamped = utf16_offset.min(self.utf16_len());
                let char_idx = match char_to_utf16.binary_search(&clamped) {
                    Ok(i) => i,
                    Err(i) => i.saturating_sub(1),
                };
                char_to_byte.get(char_idx).copied().unwrap_or(0)
            }
        }
    }

    #[inline]
    fn byte_range_of_utf16(&self, range: Utf16Range) -> (usize, usize) {
        match self {
            Self::Ascii { len } => {
                let start = range.start.min(*len);
                let end = range.end.min(*len);
                if start >= end {
                    (start, start)
                } else {
                    (start, end)
                }
            }
            Self::Utf8 {
                char_to_utf16,
                char_to_byte,
            } => {
                let total = self.utf16_len();
                let start_u = range.start.min(total);
                let end_u = range.end.min(total);
                let start_char = match char_to_utf16.binary_search(&start_u) {
                    Ok(i) => i,
                    Err(i) => i.saturating_sub(1),
                };
                let byte_start = char_to_byte.get(start_char).copied().unwrap_or(0);
                if start_u >= end_u {
                    return (byte_start, byte_start);
                }
                let end_char = match char_to_utf16.binary_search(&end_u) {
                    Ok(i) => i,
                    Err(i) => i.min(char_to_byte.len().saturating_sub(1)),
                };
                let byte_end = char_to_byte.get(end_char).copied().unwrap_or(byte_start);
                (byte_start, byte_end)
            }
        }
    }

    #[inline]
    fn utf16_range(&self, span: Span) -> Utf16Range {
        Utf16Range {
            start: self.utf16_of_char(span.start.index()),
            end: self.utf16_of_char(span.end.index()),
        }
    }

    #[inline]
    fn slice_span<'a>(&self, content: &'a str, span: Span) -> &'a str {
        let start = self.byte_of_char(span.start.index());
        let end = self.byte_of_char(span.end.index()).max(start);
        &content[start..end]
    }
}

fn decimal_digits(mut n: usize) -> usize {
    let mut digits = 1usize;
    while n >= 10 {
        n /= 10;
        digits += 1;
    }
    digits
}

/// Resolve 1-based `(line, column)` and render a 3-line code frame with a caret (`^`)
/// aligned to the UTF-16 column using O(log N) offset lookups.
pub(crate) fn locate_and_format_code_frame(
    content: &str,
    lines: &LineCounter,
    offsets: &OffsetIndex,
    utf16_offset: usize,
) -> (usize, usize, String) {
    let total_lines = lines.line_starts.len();
    if total_lines == 0 {
        return (1, 1, "1 |\n  | ^".to_string());
    }

    let total_utf16 = offsets.utf16_len();
    let has_trailing_newline = total_lines > 1 && lines.line_starts[total_lines - 1] >= total_utf16;
    let last_content_line_idx = if has_trailing_newline {
        total_lines - 2
    } else {
        total_lines - 1
    };

    let clamped_offset = utf16_offset.min(total_utf16);
    let (raw_line, _) = lines.line_pos(clamped_offset);
    let line_idx = raw_line.saturating_sub(1).min(last_content_line_idx);

    let line_slice = |idx: usize| -> &str {
        let start_u = lines.line_starts[idx].min(total_utf16);
        let end_u = lines
            .line_starts
            .get(idx + 1)
            .copied()
            .unwrap_or(total_utf16)
            .min(total_utf16);
        let start_b = offsets.byte_of_utf16(start_u);
        let end_b = offsets.byte_of_utf16(end_u).max(start_b);
        let raw = &content[start_b..end_b];
        let raw = raw.strip_suffix('\n').unwrap_or(raw);
        raw.strip_suffix('\r').unwrap_or(raw)
    };

    let err_line_text = line_slice(line_idx);
    let err_line_utf16_len: usize = err_line_text.chars().map(char::len_utf16).sum();
    let col_zero = clamped_offset
        .saturating_sub(lines.line_starts[line_idx])
        .min(err_line_utf16_len);

    let start_idx = line_idx.saturating_sub(1);
    let end_idx = (line_idx + 1).min(last_content_line_idx);
    let width = decimal_digits(end_idx + 1);

    let mut frame = String::new();
    for idx in start_idx..=end_idx {
        if idx > start_idx {
            frame.push('\n');
        }
        let text = if idx == line_idx {
            err_line_text
        } else {
            line_slice(idx)
        };
        if text.is_empty() {
            let _ = write!(frame, "{:>width$} |", idx + 1);
        } else {
            let _ = write!(frame, "{:>width$} | {text}", idx + 1);
        }
        if idx == line_idx {
            frame.push('\n');
            let _ = write!(frame, "{:>width$} | ", "");
            let mut consumed = 0usize;
            for ch in err_line_text.chars() {
                if consumed >= col_zero {
                    break;
                }
                if ch == '\t' {
                    frame.push('\t');
                    consumed += 1;
                } else {
                    let step = ch.len_utf16().min(col_zero - consumed);
                    for _ in 0..step {
                        frame.push(' ');
                    }
                    consumed += step;
                }
            }
            frame.push('^');
        }
    }

    (line_idx + 1, col_zero + 1, frame)
}

/// Detect aliases that have no preceding anchor in document order, matching
/// `unresolvedAliases()` in `packages/include/src/yaml.ts`.
pub fn unresolved_aliases(root: &YamlNode) -> Vec<YamlError> {
    let mut seen_anchors = HashSet::new();
    let mut unresolved: Vec<(String, Utf16Range)> = Vec::new();
    collect_alias_issues(root, &mut seen_anchors, &mut unresolved, 0);

    format_unresolved_aliases(unresolved, &seen_anchors)
}

fn collect_alias_issues(
    node: &YamlNode,
    seen_anchors: &mut HashSet<String>,
    unresolved: &mut Vec<(String, Utf16Range)>,
    depth: usize,
) {
    if let Some(anchor) = node.anchor() {
        seen_anchors.insert(anchor.to_string());
    }
    match node {
        YamlNode::Alias { name, range } => {
            if !seen_anchors.contains(name) {
                unresolved.push((name.clone(), *range));
            }
        }
        YamlNode::Scalar { .. } => {}
        YamlNode::Seq { items, .. } => {
            if depth >= MAX_EVAL_DEPTH {
                return;
            }
            for item in items {
                collect_alias_issues(item, seen_anchors, unresolved, depth + 1);
            }
        }
        YamlNode::Map { entries, .. } => {
            if depth >= MAX_EVAL_DEPTH {
                return;
            }
            for (k, v) in entries {
                collect_alias_issues(k, seen_anchors, unresolved, depth + 1);
                collect_alias_issues(v, seen_anchors, unresolved, depth + 1);
            }
        }
    }
}

struct EvalBudget {
    remaining_nodes: usize,
    depth: usize,
}

impl EvalBudget {
    fn new() -> Self {
        Self {
            remaining_nodes: MAX_EVAL_NODES,
            depth: 0,
        }
    }

    #[inline]
    fn charge(&mut self, nodes: usize, range: Utf16Range) -> Result<(), YamlError> {
        match self.remaining_nodes.checked_sub(nodes) {
            Some(remaining) => {
                self.remaining_nodes = remaining;
                Ok(())
            }
            None => Err(YamlError::new(
                format!("YAML evaluation node budget exceeded (limit: {MAX_EVAL_NODES} nodes)"),
                range,
            )),
        }
    }

    #[inline]
    fn enter(&mut self, range: Utf16Range) -> Result<(), YamlError> {
        if self.depth >= MAX_EVAL_DEPTH {
            return Err(YamlError::new(
                format!("YAML evaluation nesting depth exceeded (limit: {MAX_EVAL_DEPTH})"),
                range,
            ));
        }
        self.depth += 1;
        Ok(())
    }

    #[inline]
    fn exit(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }
}

fn eval_node_no_anchors(
    node: &YamlNode,
    budget: &mut EvalBudget,
) -> Result<ConfigValue, YamlError> {
    match node {
        YamlNode::Scalar { value, range, .. } => {
            budget.charge(1, *range)?;
            Ok(value.clone())
        }
        YamlNode::Seq {
            items, raw, range, ..
        } => {
            budget.charge(1, *range)?;
            budget.enter(*range)?;
            let mut evaluated = Vec::with_capacity(items.len());
            for item in items {
                match eval_node_no_anchors(item, budget) {
                    Ok(val) => evaluated.push(val),
                    Err(err) => {
                        budget.exit();
                        return Err(err);
                    }
                }
            }
            budget.exit();
            let seq = ConfigValue::Array(evaluated);
            Ok(if *raw {
                ConfigValue::RawValue(Box::new(seq))
            } else {
                seq
            })
        }
        YamlNode::Map {
            entries,
            raw,
            range,
            ..
        } => {
            budget.charge(1, *range)?;
            budget.enter(*range)?;
            let mut evaluated = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                match eval_node_no_anchors(v, budget) {
                    Ok(val) => evaluated.push((k.scalar_key_string(), val)),
                    Err(err) => {
                        budget.exit();
                        return Err(err);
                    }
                }
            }
            budget.exit();
            let map = ConfigValue::object(evaluated);
            Ok(if *raw {
                ConfigValue::RawValue(Box::new(map))
            } else {
                map
            })
        }
        YamlNode::Alias { range, .. } => {
            budget.charge(1, *range)?;
            Ok(ConfigValue::Null)
        }
    }
}

fn eval_node(
    node: &YamlNode,
    anchors: &mut HashMap<String, (ConfigValue, usize)>,
    budget: &mut EvalBudget,
) -> Result<(ConfigValue, usize), YamlError> {
    let (result, count) = match node {
        YamlNode::Scalar { value, range, .. } => {
            budget.charge(1, *range)?;
            (value.clone(), 1)
        }
        YamlNode::Seq {
            items, raw, range, ..
        } => {
            budget.charge(1, *range)?;
            budget.enter(*range)?;
            let mut evaluated = Vec::with_capacity(items.len());
            let mut total_nodes = 1usize;
            for item in items {
                match eval_node(item, anchors, budget) {
                    Ok((val, item_nodes)) => {
                        total_nodes = total_nodes.saturating_add(item_nodes);
                        evaluated.push(val);
                    }
                    Err(err) => {
                        budget.exit();
                        return Err(err);
                    }
                }
            }
            budget.exit();
            let seq = ConfigValue::Array(evaluated);
            let val = if *raw {
                ConfigValue::RawValue(Box::new(seq))
            } else {
                seq
            };
            (val, total_nodes)
        }
        YamlNode::Map {
            entries,
            raw,
            range,
            ..
        } => {
            budget.charge(1, *range)?;
            budget.enter(*range)?;
            let mut evaluated = Vec::with_capacity(entries.len());
            let mut total_nodes = 1usize;
            for (k, v) in entries {
                match eval_node(v, anchors, budget) {
                    Ok((val, val_nodes)) => {
                        total_nodes = total_nodes.saturating_add(val_nodes);
                        evaluated.push((k.scalar_key_string(), val));
                    }
                    Err(err) => {
                        budget.exit();
                        return Err(err);
                    }
                }
            }
            budget.exit();
            let map = ConfigValue::object(evaluated);
            let val = if *raw {
                ConfigValue::RawValue(Box::new(map))
            } else {
                map
            };
            (val, total_nodes)
        }
        YamlNode::Alias { name, range } => {
            if let Some((val, cached_nodes)) = anchors.get(name) {
                budget.charge(*cached_nodes, *range)?;
                (val.clone(), *cached_nodes)
            } else {
                budget.charge(1, *range)?;
                (ConfigValue::Null, 1)
            }
        }
    };
    if let Some(anchor) = node.anchor() {
        anchors.insert(anchor.to_string(), (result.clone(), count));
    }
    Ok((result, count))
}

/// Extract anchor names (`&name`) and alias names (`*name`) in document order from spans.
fn extract_sigil_name(slice: &str, sigil: char) -> Option<String> {
    let idx = slice.find(sigil)?;
    let rest = &slice[idx + sigil.len_utf8()..];
    let name: String = rest
        .chars()
        .take_while(|c| !c.is_whitespace() && !matches!(c, ',' | '[' | ']' | '{' | '}'))
        .collect();
    if name.is_empty() { None } else { Some(name) }
}

/// Extract the anchor name that immediately precedes or is inside `span` in `content`.
fn find_anchor_name(content: &str, offsets: &OffsetIndex, span: Span) -> Option<String> {
    let slice = offsets.slice_span(content, span);
    if let Some(name) = extract_sigil_name(slice, '&') {
        return Some(name);
    }
    // Look backwards from `span.start` across whitespace, newlines, and tags (`!...`) for `&name`.
    let start_byte = offsets.byte_of_char(span.start.index());
    let mut prefix = content[..start_byte].trim_end();
    // Skip any preceding tag token like `!!raw` or `!tag`
    while let Some(last_ws) = prefix.rfind(|c: char| c.is_whitespace()) {
        let tok = &prefix[last_ws + 1..];
        if tok.starts_with('&') {
            return extract_sigil_name(tok, '&');
        }
        if tok.starts_with('!') {
            prefix = prefix[..last_ws].trim_end();
            continue;
        }
        break;
    }
    if prefix.starts_with('&') {
        return extract_sigil_name(prefix, '&');
    }
    if let Some(pos) = prefix.rfind('&') {
        let candidate = &prefix[pos..];
        if !candidate.contains('\n') || candidate.split_whitespace().count() <= 2 {
            return extract_sigil_name(candidate, '&');
        }
    }
    None
}

/// Normalize a scalar's UTF-16 range so quoted scalars span from their opening quote
/// through their closing quote (inclusive of the closing quote, exclusive of trailing chars).
fn normalize_scalar_range(
    content: &str,
    offsets: &OffsetIndex,
    span: Span,
    style: YamlScalarStyle,
) -> Utf16Range {
    let mut range = offsets.utf16_range(span);
    if matches!(
        style,
        YamlScalarStyle::DoubleQuoted | YamlScalarStyle::SingleQuoted
    ) {
        let quote = if style == YamlScalarStyle::DoubleQuoted {
            '"'
        } else {
            '\''
        };
        let start_byte = offsets.byte_of_char(span.start.index());
        let tail = &content[start_byte..];
        if let Some(first_q) = tail.find(quote) {
            let mut chars = tail[first_q..].char_indices().peekable();
            let _ = chars.next(); // skip opening quote
            let mut end_rel = None;
            while let Some((idx, ch)) = chars.next() {
                if style == YamlScalarStyle::DoubleQuoted && ch == '\\' {
                    let _ = chars.next();
                    continue;
                }
                if style == YamlScalarStyle::SingleQuoted && ch == '\'' {
                    if let Some(&(_, '\'')) = chars.peek() {
                        let _ = chars.next();
                        continue;
                    }
                    end_rel = Some(first_q + idx + ch.len_utf8());
                    break;
                }
                if ch == quote {
                    end_rel = Some(first_q + idx + ch.len_utf8());
                    break;
                }
            }
            if let Some(end_r) = end_rel {
                let start_utf16 = offsets.utf16_of_byte(start_byte + first_q);
                let end_utf16 = offsets.utf16_of_byte(start_byte + end_r);
                range = Utf16Range {
                    start: start_utf16,
                    end: end_utf16,
                };
            }
        }
    }
    range
}

/// Lexical fallback scan for unresolved aliases when `saphyr-parser` aborts early
/// on the first unknown anchor, matching `unresolvedAliases()` diagnostics.
fn scan_unresolved_aliases_lexically(content: &str) -> Vec<YamlError> {
    let mut seen_anchors = HashSet::new();
    let mut unresolved: Vec<(String, Utf16Range)> = Vec::new();

    let mut chars = content.char_indices().peekable();
    let mut in_single = false;
    let mut in_double = false;
    let mut in_comment = false;
    let mut utf16_pos = 0usize;

    while let Some((byte_idx, ch)) = chars.next() {
        let ch_utf16 = ch.len_utf16();
        if in_comment {
            if ch == '\n' {
                in_comment = false;
            }
            utf16_pos += ch_utf16;
            continue;
        }
        if in_single {
            if ch == '\'' {
                if let Some(&(_, '\'')) = chars.peek()
                    && let Some((_, next_c)) = chars.next()
                {
                    utf16_pos += ch_utf16 + next_c.len_utf16();
                    continue;
                }
                in_single = false;
            }
            utf16_pos += ch_utf16;
            continue;
        }
        if in_double {
            if ch == '\\' {
                if let Some((_, next_c)) = chars.next() {
                    utf16_pos += ch_utf16 + next_c.len_utf16();
                    continue;
                }
            } else if ch == '"' {
                in_double = false;
            }
            utf16_pos += ch_utf16;
            continue;
        }

        match ch {
            '\'' => in_single = true,
            '"' => in_double = true,
            '#' => {
                let prev = content[..byte_idx].chars().next_back();
                if prev.is_none() || prev.is_some_and(char::is_whitespace) {
                    in_comment = true;
                }
            }
            '&' | '*' => {
                let prev = content[..byte_idx].chars().next_back();
                let at_boundary = prev.is_none()
                    || prev
                        .is_some_and(|c| c.is_whitespace() || matches!(c, '[' | '{' | ',' | ':'));
                if at_boundary {
                    let start_utf16 = utf16_pos;
                    let mut name = String::new();
                    let mut end_utf16 = utf16_pos + ch_utf16;
                    while let Some(&(_, next_c)) = chars.peek() {
                        if next_c.is_whitespace()
                            || matches!(next_c, ',' | '[' | ']' | '{' | '}' | ':')
                        {
                            break;
                        }
                        name.push(next_c);
                        end_utf16 += next_c.len_utf16();
                        chars.next();
                    }
                    if !name.is_empty() {
                        if ch == '&' {
                            seen_anchors.insert(name);
                        } else if !seen_anchors.contains(&name) {
                            unresolved.push((
                                name,
                                Utf16Range {
                                    start: start_utf16,
                                    end: end_utf16,
                                },
                            ));
                        }
                    }
                    utf16_pos = end_utf16;
                    continue;
                }
            }
            _ => {}
        }
        utf16_pos += ch_utf16;
    }

    format_unresolved_aliases(unresolved, &seen_anchors)
}

fn format_unresolved_aliases(
    unresolved: Vec<(String, Utf16Range)>,
    seen_anchors: &HashSet<String>,
) -> Vec<YamlError> {
    unresolved
        .into_iter()
        .map(|(name, range)| {
            let message = if seen_anchors.contains(&name) {
                format!("Alias *{name} must follow its anchor")
            } else {
                format!("Unresolved alias: *{name}")
            };
            YamlError::new(message, range)
        })
        .collect()
}

/// Resolve a plain scalar using YAML 1.2 core schema (ignoring YAML 1.1 extensions).
pub fn resolve_core_scalar(text: &str) -> ConfigValue {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return ConfigValue::Null;
    }

    match bytes[0] {
        b'n' | b'N' | b'~' => {
            if matches!(text, "null" | "Null" | "NULL" | "~") {
                return ConfigValue::Null;
            }
            return ConfigValue::String(text.to_string());
        }
        b't' | b'T' => {
            if matches!(text, "true" | "True" | "TRUE") {
                return ConfigValue::Bool(true);
            }
            return ConfigValue::String(text.to_string());
        }
        b'f' | b'F' => {
            if matches!(text, "false" | "False" | "FALSE") {
                return ConfigValue::Bool(false);
            }
            return ConfigValue::String(text.to_string());
        }
        b'0'..=b'9' | b'+' | b'-' | b'.' => {}
        _ => return ConfigValue::String(text.to_string()),
    }

    match text {
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => {
            return ConfigValue::Float(f64::INFINITY);
        }
        "-.inf" | "-.Inf" | "-.INF" => return ConfigValue::Float(f64::NEG_INFINITY),
        ".nan" | ".NaN" | ".NAN" => return ConfigValue::Float(f64::NAN),
        _ => {}
    }

    // YAML 1.2 core schema integers: decimal, 0o octal, 0x hex (no 0b binary, no leading-0 octal).
    if let Some(oct) = text.strip_prefix("0o") {
        if !oct.is_empty()
            && oct.bytes().all(|b| (b'0'..=b'7').contains(&b))
            && let Ok(v) = i64::from_str_radix(oct, 8)
        {
            return ConfigValue::Int(v);
        }
    } else if let Some(hex) = text.strip_prefix("0x") {
        if !hex.is_empty()
            && hex.bytes().all(|b| b.is_ascii_hexdigit())
            && let Ok(v) = i64::from_str_radix(hex, 16)
        {
            return ConfigValue::Int(v);
        }
    } else if is_yaml12_decimal_int(text) {
        if let Ok(v) = text.parse::<i64>() {
            return ConfigValue::Int(v);
        }
        if let Ok(v) = text.parse::<f64>() {
            return ConfigValue::Float(v);
        }
    } else if is_yaml12_float(text)
        && let Ok(v) = text.parse::<f64>()
    {
        return ConfigValue::Float(v);
    }

    ConfigValue::String(text.to_string())
}

#[inline]
fn is_yaml12_decimal_int(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let start = if matches!(bytes[0], b'+' | b'-') {
        1
    } else {
        0
    };
    start < bytes.len() && bytes[start..].iter().all(|b| b.is_ascii_digit())
}

#[inline]
fn is_yaml12_float(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let mut i = if matches!(bytes[0], b'+' | b'-') {
        1
    } else {
        0
    };
    let mut has_digits_before = false;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        has_digits_before = true;
        i += 1;
    }
    let mut has_dot = false;
    let mut has_digits_after = false;
    if i < bytes.len() && bytes[i] == b'.' {
        has_dot = true;
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            has_digits_after = true;
            i += 1;
        }
    }
    if !has_digits_before && !has_digits_after {
        return false;
    }
    let mut has_exp = false;
    if i < bytes.len() && matches!(bytes[i], b'e' | b'E') {
        has_exp = true;
        i += 1;
        if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
            i += 1;
        }
        let exp_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == exp_start {
            return false;
        }
    }
    i == bytes.len() && (has_dot || has_exp)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TagKind {
    None,
    Js,
    Raw,
    Str,
    Int,
    Float,
    Bool,
    Null,
    Seq,
    Map,
    Unknown,
}

#[inline]
fn classify_tag(tag: Option<&saphyr_parser::Tag>) -> TagKind {
    let Some(tag) = tag else {
        return TagKind::None;
    };
    if tag.handle == "tag:yaml.org,2002:" {
        match tag.suffix.as_str() {
            "js" => TagKind::Js,
            "raw" => TagKind::Raw,
            "str" => TagKind::Str,
            "int" => TagKind::Int,
            "float" => TagKind::Float,
            "bool" => TagKind::Bool,
            "null" => TagKind::Null,
            "seq" => TagKind::Seq,
            "map" => TagKind::Map,
            _ => TagKind::Unknown,
        }
    } else {
        TagKind::Unknown
    }
}

enum ContainerFrame {
    Seq {
        items: Vec<YamlNode>,
        raw: bool,
        anchor: Option<String>,
        start: usize,
    },
    Map {
        entries: Vec<(YamlNode, YamlNode)>,
        pending_key: Option<YamlNode>,
        raw: bool,
        anchor: Option<String>,
        start: usize,
    },
}

/// Parse YAML (or JSON as YAML 1.2) into a `ParsedDocument` with source ranges,
/// custom `!!js` / `!!raw` tags, and unresolved alias diagnostics.
pub fn parse_yaml(content: &str) -> ParsedDocument {
    parse_yaml_with_offsets(content).0
}

/// Parse YAML (or JSON as YAML 1.2) into a `ParsedDocument` alongside a precomputed
/// UTF-16 [`OffsetIndex`] for source-location and expression-seeking operations.
pub fn parse_yaml_with_offsets(content: &str) -> (ParsedDocument, OffsetIndex) {
    let (lines, offsets) = OffsetIndex::build_with_lines(content);
    let mut errors: Vec<YamlError> = Vec::new();
    let mut stack: Vec<ContainerFrame> = Vec::with_capacity(8);
    let mut root: Option<YamlNode> = None;
    let mut anchor_id_to_name: HashMap<usize, String> = HashMap::new();
    let mut has_aliases = false;

    let push_node =
        |node: YamlNode, stack: &mut Vec<ContainerFrame>, root: &mut Option<YamlNode>| {
            if let Some(frame) = stack.last_mut() {
                match frame {
                    ContainerFrame::Seq { items, .. } => items.push(node),
                    ContainerFrame::Map {
                        entries,
                        pending_key,
                        ..
                    } => {
                        if let Some(key) = pending_key.take() {
                            entries.push((key, node));
                        } else {
                            *pending_key = Some(node);
                        }
                    }
                }
            } else {
                *root = Some(node);
            }
        };

    let resolve_anchor_and_tag = |anchor_id: usize,
                                  tag: Option<&saphyr_parser::Tag>,
                                  span: Span,
                                  range: Utf16Range,
                                  anchor_id_to_name: &mut HashMap<usize, String>,
                                  errors: &mut Vec<YamlError>|
     -> (Option<String>, TagKind) {
        let anchor = if anchor_id != 0 {
            let name = find_anchor_name(content, &offsets, span)
                .unwrap_or_else(|| format!("anchor_{anchor_id}"));
            anchor_id_to_name.insert(anchor_id, name.clone());
            Some(name)
        } else {
            None
        };

        let tag_kind = classify_tag(tag);
        if tag_kind == TagKind::Unknown {
            let tag_str = tag
                .map(|t| format!("{}{}", t.handle, t.suffix))
                .unwrap_or_default();
            errors.push(YamlError::new(format!("Unresolved tag: {tag_str}"), range));
        }

        (anchor, tag_kind)
    };

    let mut parser = Parser::new_from_str(content);
    for item in parser.by_ref() {
        let (event, span) = match item {
            Ok(pair) => pair,
            Err(err) => {
                if err.info().contains("unknown anchor") {
                    let alias_errors = scan_unresolved_aliases_lexically(content);
                    if !alias_errors.is_empty() {
                        errors.extend(alias_errors);
                        break;
                    }
                }
                let marker = err.marker();
                let pos = offsets.utf16_of_char(marker.index());
                errors.push(YamlError::new(
                    err.info(),
                    Utf16Range {
                        start: pos,
                        end: pos,
                    },
                ));
                break;
            }
        };

        match event {
            Event::Nothing
            | Event::StreamStart
            | Event::StreamEnd
            | Event::DocumentStart(_)
            | Event::DocumentEnd => {}
            Event::Alias(anchor_id) => {
                has_aliases = true;
                let range = offsets.utf16_range(span);
                let name = extract_sigil_name(offsets.slice_span(content, span), '*')
                    .or_else(|| anchor_id_to_name.get(&anchor_id).cloned())
                    .unwrap_or_else(|| format!("anchor_{anchor_id}"));
                push_node(YamlNode::Alias { name, range }, &mut stack, &mut root);
            }
            Event::Scalar(text, style, anchor_id, tag) => {
                let yaml_style: YamlScalarStyle = style.into();
                let range = if matches!(
                    yaml_style,
                    YamlScalarStyle::DoubleQuoted | YamlScalarStyle::SingleQuoted
                ) {
                    normalize_scalar_range(content, &offsets, span, yaml_style)
                } else {
                    offsets.utf16_range(span)
                };
                let (anchor, tag_kind) = if anchor_id == 0 && tag.is_none() {
                    (None, TagKind::None)
                } else {
                    resolve_anchor_and_tag(
                        anchor_id,
                        tag.as_deref(),
                        span,
                        range,
                        &mut anchor_id_to_name,
                        &mut errors,
                    )
                };

                let raw_text = text.into_owned();
                let value = match tag_kind {
                    TagKind::None => {
                        if style == ScalarStyle::Plain {
                            resolve_core_scalar(&raw_text)
                        } else {
                            ConfigValue::String(raw_text.clone())
                        }
                    }
                    TagKind::Js => ConfigValue::JsExpr(raw_text.clone()),
                    TagKind::Raw => {
                        ConfigValue::RawValue(Box::new(ConfigValue::String(raw_text.clone())))
                    }
                    TagKind::Str => ConfigValue::String(raw_text.clone()),
                    TagKind::Null => ConfigValue::Null,
                    TagKind::Bool => match raw_text.as_str() {
                        "true" | "True" | "TRUE" => ConfigValue::Bool(true),
                        "false" | "False" | "FALSE" => ConfigValue::Bool(false),
                        _ => ConfigValue::String(raw_text.clone()),
                    },
                    TagKind::Int | TagKind::Float => resolve_core_scalar(&raw_text),
                    TagKind::Seq | TagKind::Map | TagKind::Unknown => {
                        ConfigValue::String(raw_text.clone())
                    }
                };

                push_node(
                    YamlNode::Scalar {
                        value,
                        raw_text,
                        style: yaml_style,
                        anchor,
                        range,
                    },
                    &mut stack,
                    &mut root,
                );
            }
            Event::SequenceStart(anchor_id, tag) => {
                let range = offsets.utf16_range(span);
                if stack.len() >= MAX_EVAL_DEPTH {
                    errors.push(YamlError::new(
                        format!("YAML evaluation nesting depth exceeded (limit: {MAX_EVAL_DEPTH})"),
                        range,
                    ));
                    break;
                }
                let (anchor, tag_kind) = if anchor_id == 0 && tag.is_none() {
                    (None, TagKind::None)
                } else {
                    resolve_anchor_and_tag(
                        anchor_id,
                        tag.as_deref(),
                        span,
                        range,
                        &mut anchor_id_to_name,
                        &mut errors,
                    )
                };
                stack.push(ContainerFrame::Seq {
                    items: Vec::new(),
                    raw: tag_kind == TagKind::Raw,
                    anchor,
                    start: range.start,
                });
            }
            Event::SequenceEnd => {
                let range = offsets.utf16_range(span);
                if let Some(ContainerFrame::Seq {
                    items,
                    raw,
                    anchor,
                    start,
                }) = stack.pop()
                {
                    let node = YamlNode::Seq {
                        items,
                        raw,
                        anchor,
                        range: Utf16Range {
                            start,
                            end: range.end.max(start),
                        },
                    };
                    push_node(node, &mut stack, &mut root);
                }
            }
            Event::MappingStart(anchor_id, tag) => {
                let range = offsets.utf16_range(span);
                if stack.len() >= MAX_EVAL_DEPTH {
                    errors.push(YamlError::new(
                        format!("YAML evaluation nesting depth exceeded (limit: {MAX_EVAL_DEPTH})"),
                        range,
                    ));
                    break;
                }
                let (anchor, tag_kind) = if anchor_id == 0 && tag.is_none() {
                    (None, TagKind::None)
                } else {
                    resolve_anchor_and_tag(
                        anchor_id,
                        tag.as_deref(),
                        span,
                        range,
                        &mut anchor_id_to_name,
                        &mut errors,
                    )
                };
                stack.push(ContainerFrame::Map {
                    entries: Vec::new(),
                    pending_key: None,
                    raw: tag_kind == TagKind::Raw,
                    anchor,
                    start: range.start,
                });
            }
            Event::MappingEnd => {
                let range = offsets.utf16_range(span);
                if let Some(ContainerFrame::Map {
                    entries,
                    raw,
                    anchor,
                    start,
                    ..
                }) = stack.pop()
                {
                    let key_index = MapKeyIndex::build(&entries);
                    let node = YamlNode::Map {
                        entries,
                        key_index,
                        raw,
                        anchor,
                        range: Utf16Range {
                            start,
                            end: range.end.max(start),
                        },
                    };
                    push_node(node, &mut stack, &mut root);
                }
            }
        }
    }

    if has_aliases && let Some(ref root_node) = root {
        errors.extend(unresolved_aliases(root_node));
    }

    let value = match &root {
        Some(node) if errors.is_empty() => {
            let mut budget = EvalBudget::new();
            let eval_result = if anchor_id_to_name.is_empty() && !has_aliases {
                eval_node_no_anchors(node, &mut budget)
            } else {
                let mut anchors = HashMap::with_capacity(anchor_id_to_name.len());
                eval_node(node, &mut anchors, &mut budget).map(|(value, _)| value)
            };
            match eval_result {
                Ok(value) => value,
                Err(err) => {
                    errors.push(err);
                    ConfigValue::Null
                }
            }
        }
        _ => ConfigValue::Null,
    };

    for err in &mut errors {
        err.populate_location(content, &lines, &offsets);
    }

    (
        ParsedDocument {
            root,
            value,
            lines,
            errors,
        },
        offsets,
    )
}

/// Serialize a `ConfigValue` into YAML with `!!js` and `!!raw` tags and single-quote
/// preference, matching `dumpYaml()` in `packages/include/src/yaml.ts`.
pub fn dump_yaml(value: &ConfigValue) -> String {
    let mut out = String::with_capacity(128);
    write_yaml_value(value, 0, 0, &mut out);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Serialize a slice of [`ConfigValue`] items as a root YAML sequence without
/// cloning into a temporary [`ConfigValue::Array`].
///
/// Produces byte-for-byte identical output to `dump_yaml(&ConfigValue::Array(items.to_vec()))`.
pub fn dump_yaml_array(items: &[ConfigValue]) -> String {
    let mut out = String::with_capacity(128.max(items.len().saturating_mul(64)));
    if items.is_empty() {
        out.push_str("[]");
    } else {
        write_yaml_seq(items, 0, 1, &mut out);
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn needs_quotes(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return true;
    }
    if matches!(
        s,
        "null"
            | "Null"
            | "NULL"
            | "~"
            | "true"
            | "True"
            | "TRUE"
            | "false"
            | "False"
            | "FALSE"
            | ".inf"
            | ".Inf"
            | ".INF"
            | "+.inf"
            | "+.Inf"
            | "+.INF"
            | "-.inf"
            | "-.Inf"
            | "-.INF"
            | ".nan"
            | ".NaN"
            | ".NAN"
    ) {
        return true;
    }
    if is_yaml12_decimal_int(s) || is_yaml12_float(s) || s.starts_with("0x") || s.starts_with("0o")
    {
        return true;
    }
    if matches!(bytes[0], b' ' | b'\t') || matches!(bytes[bytes.len() - 1], b' ' | b'\t' | b':') {
        return true;
    }
    if matches!(
        bytes[0],
        b'@' | b'`'
            | b'!'
            | b'&'
            | b'*'
            | b'?'
            | b':'
            | b'-'
            | b'['
            | b']'
            | b'{'
            | b'}'
            | b'#'
            | b','
            | b'|'
            | b'>'
            | b'\''
            | b'"'
            | b'%'
    ) {
        return true;
    }
    bytes.iter().any(|&b| b < 0x20 || b == b'#') || s.contains(": ")
}

fn write_yaml_string(s: &str, out: &mut String) {
    if !needs_quotes(s) {
        out.push_str(s);
        return;
    }
    let has_control = s.as_bytes().iter().any(|&b| b < 0x20 || b == 0x7f);
    if !has_control && !s.contains('\'') {
        out.push('\'');
        out.push_str(s);
        out.push('\'');
        return;
    }
    if !has_control && !s.contains('"') {
        out.push('"');
        out.push_str(s);
        out.push('"');
        return;
    }
    // Fall back to double-quoted escaped string.
    out.reserve(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[inline]
fn write_indent(mut indent: usize, out: &mut String) {
    const SPACES: &str = "                                ";
    while indent >= SPACES.len() {
        out.push_str(SPACES);
        indent -= SPACES.len();
    }
    if indent > 0 {
        out.push_str(&SPACES[..indent]);
    }
}

#[inline]
fn is_inline_scalar(value: &ConfigValue) -> bool {
    match value {
        ConfigValue::Null
        | ConfigValue::Bool(_)
        | ConfigValue::Int(_)
        | ConfigValue::Float(_)
        | ConfigValue::String(_)
        | ConfigValue::JsExpr(_)
        | ConfigValue::Opaque(_) => true,
        ConfigValue::Array(items) => items.is_empty(),
        ConfigValue::Object(entries) => entries.is_empty(),
        ConfigValue::RawValue(inner) => is_inline_scalar(inner),
    }
}

fn write_yaml_value(value: &ConfigValue, indent: usize, depth: usize, out: &mut String) {
    if depth >= MAX_EVAL_DEPTH {
        out.push_str("null");
        return;
    }
    match value {
        ConfigValue::Null => out.push_str("null"),
        ConfigValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        ConfigValue::Int(i) => {
            let _ = write!(out, "{i}");
        }
        ConfigValue::Float(f) => {
            if f.is_nan() {
                out.push_str(".nan");
            } else if f.is_infinite() {
                out.push_str(if f.is_sign_negative() {
                    "-.inf"
                } else {
                    ".inf"
                });
            } else {
                let _ = write!(out, "{f}");
            }
        }
        ConfigValue::String(s) => write_yaml_string(s, out),
        ConfigValue::JsExpr(expr) => {
            out.push_str("!!js ");
            write_yaml_string(expr, out);
        }
        ConfigValue::Opaque(id) => {
            let _ = write!(out, "'<opaque:{id}>'");
        }
        ConfigValue::RawValue(inner) => match inner.as_ref() {
            ConfigValue::Array(items) if !items.is_empty() => {
                out.push_str("!!raw\n");
                write_yaml_seq(items, indent, depth + 1, out);
            }
            ConfigValue::Object(entries) if !entries.is_empty() => {
                out.push_str("!!raw\n");
                write_yaml_map(entries, indent, depth + 1, out);
            }
            other => {
                out.push_str("!!raw ");
                write_yaml_value(other, indent, depth + 1, out);
            }
        },
        ConfigValue::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
            } else {
                write_yaml_seq(items, indent, depth + 1, out);
            }
        }
        ConfigValue::Object(entries) => {
            if entries.is_empty() {
                out.push_str("{}");
            } else {
                write_yaml_map(entries, indent, depth + 1, out);
            }
        }
    }
}

fn write_yaml_seq(items: &[ConfigValue], indent: usize, depth: usize, out: &mut String) {
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        write_indent(indent, out);
        match item {
            ConfigValue::Object(entries) if !entries.is_empty() => {
                out.push_str("- ");
                write_yaml_map_after_dash(entries, indent + 2, depth + 1, out);
            }
            ConfigValue::Array(sub) if !sub.is_empty() => {
                out.push_str("-\n");
                write_yaml_seq(sub, indent + 2, depth + 1, out);
            }
            ConfigValue::RawValue(inner)
                if matches!(inner.as_ref(), ConfigValue::Array(a) if !a.is_empty())
                    || matches!(inner.as_ref(), ConfigValue::Object(o) if !o.is_empty()) =>
            {
                out.push_str("- ");
                write_yaml_value(item, indent + 2, depth + 1, out);
            }
            _ => {
                out.push_str("- ");
                write_yaml_value(item, indent + 2, depth + 1, out);
            }
        }
    }
}

fn write_yaml_map_after_dash(
    entries: &[(String, ConfigValue)],
    indent: usize,
    depth: usize,
    out: &mut String,
) {
    for (idx, (key, val)) in entries.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
            write_indent(indent, out);
        }
        write_yaml_map_entry(key, val, indent, depth, out);
    }
}

fn write_yaml_map(
    entries: &[(String, ConfigValue)],
    indent: usize,
    depth: usize,
    out: &mut String,
) {
    for (idx, (key, val)) in entries.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        write_indent(indent, out);
        write_yaml_map_entry(key, val, indent, depth, out);
    }
}

fn write_yaml_map_entry(
    key: &str,
    val: &ConfigValue,
    indent: usize,
    depth: usize,
    out: &mut String,
) {
    write_yaml_string(key, out);
    out.push(':');
    match val {
        ConfigValue::RawValue(inner)
            if matches!(inner.as_ref(), ConfigValue::Array(a) if !a.is_empty())
                || matches!(inner.as_ref(), ConfigValue::Object(o) if !o.is_empty()) =>
        {
            out.push(' ');
            write_yaml_value(val, indent + 2, depth + 1, out);
        }
        _ if is_inline_scalar(val) => {
            out.push(' ');
            write_yaml_value(val, indent + 2, depth + 1, out);
        }
        _ => {
            out.push('\n');
            write_yaml_value(val, indent + 2, depth + 1, out);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnchorStep {
    SeqItem(usize),
    MapKey(usize),
    MapValue(usize),
}

/// Safe owned index mapping anchor names to child index paths in `ParsedDocument::root`.
#[derive(Debug, Clone, Default)]
pub(crate) struct AnchorIndex {
    anchors: HashMap<String, Vec<AnchorStep>>,
}

impl AnchorIndex {
    pub(crate) fn from_doc(doc: &ParsedDocument) -> Self {
        let mut index = Self::default();
        if let Some(ref root) = doc.root {
            let mut path = Vec::new();
            index.collect(root, &mut path);
        }
        index
    }

    fn collect(&mut self, node: &YamlNode, path: &mut Vec<AnchorStep>) {
        if let Some(anchor) = node.anchor() {
            self.anchors.insert(anchor.to_string(), path.clone());
        }
        if path.len() >= MAX_EVAL_DEPTH {
            return;
        }
        match node {
            YamlNode::Seq { items, .. } => {
                for (i, item) in items.iter().enumerate() {
                    path.push(AnchorStep::SeqItem(i));
                    self.collect(item, path);
                    path.pop();
                }
            }
            YamlNode::Map { entries, .. } => {
                for (i, (k, v)) in entries.iter().enumerate() {
                    path.push(AnchorStep::MapKey(i));
                    self.collect(k, path);
                    path.pop();
                    path.push(AnchorStep::MapValue(i));
                    self.collect(v, path);
                    path.pop();
                }
            }
            YamlNode::Scalar { .. } | YamlNode::Alias { .. } => {}
        }
    }

    fn get<'a>(&self, root: &'a YamlNode, name: &str) -> Option<&'a YamlNode> {
        let steps = self.anchors.get(name)?;
        let mut node = root;
        for step in steps {
            node = match (node, *step) {
                (YamlNode::Seq { items, .. }, AnchorStep::SeqItem(i)) => items.get(i)?,
                (YamlNode::Map { entries, .. }, AnchorStep::MapKey(i)) => &entries.get(i)?.0,
                (YamlNode::Map { entries, .. }, AnchorStep::MapValue(i)) => &entries.get(i)?.1,
                _ => return None,
            };
        }
        Some(node)
    }
}

fn build_anchor_map<'a>(
    node: &'a YamlNode,
    map: &mut HashMap<&'a str, &'a YamlNode>,
    depth: usize,
) {
    if let Some(anchor) = node.anchor() {
        map.insert(anchor, node);
    }
    if depth >= MAX_EVAL_DEPTH {
        return;
    }
    match node {
        YamlNode::Seq { items, .. } => {
            for item in items {
                build_anchor_map(item, map, depth + 1);
            }
        }
        YamlNode::Map { entries, .. } => {
            for (k, v) in entries {
                build_anchor_map(k, map, depth + 1);
                build_anchor_map(v, map, depth + 1);
            }
        }
        YamlNode::Scalar { .. } | YamlNode::Alias { .. } => {}
    }
}

enum AnchorResolver<'a> {
    Lazy {
        root: &'a YamlNode,
        map: Option<HashMap<&'a str, &'a YamlNode>>,
    },
    Indexed {
        root: &'a YamlNode,
        index: &'a AnchorIndex,
    },
}

fn resolve_alias<'a>(mut node: &'a YamlNode, resolver: &mut AnchorResolver<'a>) -> &'a YamlNode {
    let mut hops = 0;
    while let YamlNode::Alias { name, .. } = node {
        if hops >= 64 {
            break;
        }
        hops += 1;
        let target = match resolver {
            AnchorResolver::Lazy { root, map } => {
                let anchors = map.get_or_insert_with(|| {
                    let mut m = HashMap::new();
                    build_anchor_map(root, &mut m, 0);
                    m
                });
                anchors.get(name.as_str()).copied()
            }
            AnchorResolver::Indexed { root, index } => index.get(root, name.as_str()),
        };
        if let Some(t) = target {
            node = t;
        } else {
            break;
        }
    }
    node
}

struct WalkResult<'a> {
    node: Option<&'a YamlNode>,
    anchor: Option<Utf16Range>,
    complete: bool,
}

fn walk<'a>(
    root: &'a YamlNode,
    path: &[PathSegment],
    mut resolver: AnchorResolver<'a>,
) -> WalkResult<'a> {
    let mut node: &'a YamlNode = root;
    let mut anchor = Some(node.range());
    let mut complete = true;

    for seg in path {
        node = resolve_alias(node, &mut resolver);
        let key_str: Cow<'_, str> = match seg {
            PathSegment::Key(k) => Cow::Borrowed(k.as_str()),
            PathSegment::Index(i) => {
                if matches!(node, YamlNode::Seq { .. }) {
                    Cow::Borrowed("")
                } else {
                    Cow::Owned(i.to_string())
                }
            }
        };
        if let YamlNode::Map { entries, .. } = node
            && key_str.as_ref() != "__rawValue"
            && entries.len() == 1
            && entries[0].0.scalar_key_eq("__rawValue")
        {
            node = resolve_alias(&entries[0].1, &mut resolver);
        }
        match node {
            YamlNode::Map {
                entries, key_index, ..
            } => {
                if let Some((k, v)) = find_map_entry(entries, key_index, key_str.as_ref()) {
                    node = v;
                    anchor = Some(k.range());
                } else {
                    complete = false;
                    break;
                }
            }
            YamlNode::Seq { items, .. } => {
                let idx = match seg {
                    PathSegment::Index(i) => Some(*i),
                    PathSegment::Key(k) => k.parse::<usize>().ok(),
                };
                if let Some(item) = idx.and_then(|i| items.get(i)) {
                    node = item;
                    anchor = Some(item.range());
                } else {
                    complete = false;
                    break;
                }
            }
            _ => {
                complete = false;
                break;
            }
        }
    }

    node = resolve_alias(node, &mut resolver);
    if matches!(node, YamlNode::Scalar { .. }) {
        anchor = Some(node.range());
    }

    WalkResult {
        node: Some(node),
        anchor,
        complete,
    }
}

/// Locate the UTF-16 range of `path` in `doc`, matching `seek()` in `packages/include/src/yaml.ts`.
pub fn seek(doc: &ParsedDocument, path: &[PathSegment]) -> Option<Utf16Range> {
    let root = doc.root.as_ref()?;
    walk(root, path, AnchorResolver::Lazy { root, map: None }).anchor
}

#[cfg(test)]
pub(crate) fn seek_indexed(
    doc: &ParsedDocument,
    path: &[PathSegment],
    anchors: &AnchorIndex,
) -> Option<Utf16Range> {
    let root = doc.root.as_ref()?;
    walk(
        root,
        path,
        AnchorResolver::Indexed {
            root,
            index: anchors,
        },
    )
    .anchor
}

#[inline]
fn is_blank(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\r')
}

fn decode_yaml_escape(next: char) -> Option<char> {
    match next {
        '0' => Some('\0'),
        'a' => Some('\x07'),
        'b' => Some('\x08'),
        't' | '\t' => Some('\t'),
        'n' => Some('\n'),
        'v' => Some('\x0b'),
        'f' => Some('\x0c'),
        'r' => Some('\r'),
        'e' => Some('\x1b'),
        ' ' => Some(' '),
        '"' => Some('"'),
        '/' => Some('/'),
        '\\' => Some('\\'),
        'N' => Some('\u{0085}'),
        '_' => Some('\u{00a0}'),
        'L' => Some('\u{2028}'),
        'P' => Some('\u{2029}'),
        _ => None,
    }
}

fn locate_utf16_byte_slice(
    content: &str,
    range: Utf16Range,
) -> Option<(&str, usize, usize, usize)> {
    if range.start >= range.end {
        return None;
    }
    let mut utf16_pos = 0usize;
    let mut byte_start = None;
    let mut slice_utf16_start = 0usize;
    let mut byte_end = content.len();

    for (byte_idx, ch) in content.char_indices() {
        let next_utf16 = utf16_pos + ch.len_utf16();
        if byte_start.is_none() && next_utf16 > range.start {
            byte_start = Some(byte_idx);
            slice_utf16_start = utf16_pos;
        }
        if next_utf16 >= range.end {
            byte_end = byte_idx + ch.len_utf8();
            utf16_pos = next_utf16;
            break;
        }
        utf16_pos = next_utf16;
    }

    let bs = byte_start?;
    let clamped_start = range.start.min(utf16_pos);
    let clamped_end = range.end.min(utf16_pos);
    if clamped_start >= clamped_end {
        return None;
    }
    Some((
        &content[bs..byte_end],
        slice_utf16_start,
        clamped_start,
        clamped_end,
    ))
}

fn scan_scalar_utf16_slice(
    slice: &str,
    slice_utf16_start: usize,
    range_start: usize,
    range_end: usize,
    style: YamlScalarStyle,
) -> Vec<usize> {
    let all_units: Vec<u16> = slice.encode_utf16().collect();
    let local_start = range_start
        .saturating_sub(slice_utf16_start)
        .min(all_units.len());
    let local_end = range_end
        .saturating_sub(slice_utf16_start)
        .min(all_units.len());
    let units_utf16 = &all_units[local_start..local_end];
    let base = slice_utf16_start + local_start;
    let mut units = Vec::new();
    let mut index = 0usize;
    let mut stop = units_utf16.len();

    match style {
        YamlScalarStyle::BlockLiteral | YamlScalarStyle::BlockFolded => {
            if index < stop
                && (units_utf16[index] == b'|' as u16 || units_utf16[index] == b'>' as u16)
            {
                let nl = units_utf16[index..stop]
                    .iter()
                    .position(|&u| u == b'\n' as u16);
                match nl {
                    Some(pos) => index += pos,
                    None => return units,
                }
            }
        }
        YamlScalarStyle::DoubleQuoted | YamlScalarStyle::SingleQuoted => {
            if stop >= index + 2 {
                index += 1;
                stop -= 1;
            }
        }
        YamlScalarStyle::Plain => {}
    }

    while index < stop {
        let code = units_utf16[index];
        let ch = char::from_u32(code as u32);
        if style == YamlScalarStyle::DoubleQuoted && code == b'\\' as u16 && index + 1 < stop {
            let next_code = units_utf16[index + 1];
            let next_ch = char::from_u32(next_code as u32).unwrap_or('\0');
            let hex_len = match next_ch {
                'x' => Some(2usize),
                'u' => Some(4usize),
                'U' => Some(8usize),
                _ => None,
            };
            let decoded: Option<char> = if let Some(len) = hex_len {
                if index + 2 + len <= stop {
                    let mut val = 0u32;
                    let mut valid = true;
                    for &u in &units_utf16[index + 2..index + 2 + len] {
                        let digit = match u {
                            0x30..=0x39 => (u - 0x30) as u32,
                            0x41..=0x46 => (u - 0x41 + 10) as u32,
                            0x61..=0x66 => (u - 0x61 + 10) as u32,
                            _ => {
                                valid = false;
                                break;
                            }
                        };
                        val = (val << 4) | digit;
                    }
                    if valid { char::from_u32(val) } else { None }
                } else {
                    None
                }
            } else {
                decode_yaml_escape(next_ch)
            };

            if let Some(decoded_ch) = decoded {
                let mut buf = [0u16; 2];
                for u in decoded_ch.encode_utf16(&mut buf).iter().copied() {
                    if char::from_u32(u as u32).is_none_or(|c| !is_blank(c)) {
                        units.push(base + index);
                    }
                }
            }
            index += 2 + hex_len.unwrap_or(0);
        } else if style == YamlScalarStyle::SingleQuoted
            && code == b'\'' as u16
            && index + 1 < stop
            && units_utf16[index + 1] == b'\'' as u16
        {
            units.push(base + index);
            index += 2;
        } else {
            if ch.is_none_or(|c| !is_blank(c)) {
                units.push(base + index);
            }
            index += 1;
        }
    }

    units
}

fn scan_scalar_utf16_with_offsets(
    content: &str,
    offsets: &OffsetIndex,
    range: Utf16Range,
    style: YamlScalarStyle,
) -> Vec<usize> {
    let total = offsets.utf16_len();
    let start_u = range.start.min(total);
    let end_u = range.end.min(total);
    if start_u >= end_u {
        return Vec::new();
    }
    let (byte_start, byte_end) = offsets.byte_range_of_utf16(Utf16Range {
        start: start_u,
        end: end_u,
    });
    let slice_utf16_start = offsets.utf16_of_byte(byte_start);
    scan_scalar_utf16_slice(
        &content[byte_start..byte_end],
        slice_utf16_start,
        start_u,
        end_u,
        style,
    )
}

/// Scan the UTF-16 offsets of each non-blank UTF-16 code unit in a scalar token,
/// matching `scanScalar()` in `packages/include/src/yaml.ts`.
pub fn scan_scalar_utf16(content: &str, range: Utf16Range, style: YamlScalarStyle) -> Vec<usize> {
    let Some((slice, slice_utf16_start, start_u, end_u)) = locate_utf16_byte_slice(content, range)
    else {
        return Vec::new();
    };
    scan_scalar_utf16_slice(slice, slice_utf16_start, start_u, end_u, style)
}

fn seek_expr_inner(
    content: &str,
    doc: &ParsedDocument,
    path: &[PathSegment],
    expr: &str,
    offset: usize,
    anchors: Option<&AnchorIndex>,
    offsets: Option<&OffsetIndex>,
) -> Option<usize> {
    let root = doc.root.as_ref()?;
    let resolver = match anchors {
        Some(index) => AnchorResolver::Indexed { root, index },
        None => AnchorResolver::Lazy { root, map: None },
    };
    let WalkResult {
        mut node, complete, ..
    } = walk(root, path, resolver);
    if !complete {
        return None;
    }
    if let Some(YamlNode::Map {
        entries, key_index, ..
    }) = node
        && let Some((_, v)) = find_map_entry(entries, key_index, "__jsExpr")
        && matches!(v, YamlNode::Scalar { .. })
    {
        node = Some(v);
    }
    let Some(YamlNode::Scalar {
        value,
        raw_text,
        style,
        range,
        ..
    }) = node
    else {
        return None;
    };

    let expr_text = match value {
        ConfigValue::JsExpr(s) => s.as_str(),
        ConfigValue::String(s) => s.as_str(),
        _ => raw_text.as_str(),
    };
    if expr_text != expr {
        return None;
    }

    let mut rank = 0usize;
    let mut total = 0usize;
    for (idx, code) in expr_text.encode_utf16().enumerate() {
        if char::from_u32(code as u32).is_some_and(is_blank) {
            continue;
        }
        if idx < offset {
            rank += 1;
        }
        total += 1;
    }

    let units = match offsets {
        Some(offsets) => scan_scalar_utf16_with_offsets(content, offsets, *range, *style),
        None => scan_scalar_utf16(content, *range, *style),
    };
    if units.len() != total || rank >= total {
        return Some(range.start);
    }
    Some(units[rank])
}

/// The UTF-16 offset of the `offset`-th UTF-16 code unit of the expression `expr`
/// written at `path`, matching `seekExpr()` in `packages/include/src/yaml.ts`.
pub fn seek_expr(
    content: &str,
    doc: &ParsedDocument,
    path: &[PathSegment],
    expr: &str,
    offset: usize,
) -> Option<usize> {
    seek_expr_inner(content, doc, path, expr, offset, None, None)
}

pub(crate) fn seek_expr_indexed(
    content: &str,
    doc: &ParsedDocument,
    path: &[PathSegment],
    expr: &str,
    offset: usize,
    anchors: &AnchorIndex,
    offsets: &OffsetIndex,
) -> Option<usize> {
    seek_expr_inner(
        content,
        doc,
        path,
        expr,
        offset,
        Some(anchors),
        Some(offsets),
    )
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use cordis_spec::value::{ConfigValue, PathSegment};

    use super::*;

    fn nested_seq_ast(depth: usize) -> YamlNode {
        let mut node = YamlNode::Scalar {
            value: ConfigValue::Int(1),
            raw_text: "1".into(),
            style: YamlScalarStyle::Plain,
            anchor: None,
            range: Utf16Range { start: 0, end: 1 },
        };
        for level in 0..depth {
            node = YamlNode::Seq {
                items: vec![node],
                raw: false,
                anchor: None,
                range: Utf16Range {
                    start: level,
                    end: level + 1,
                },
            };
        }
        node
    }

    #[test]
    fn eval_node_enforces_exact_max_eval_depth_boundary() {
        let ok_root = nested_seq_ast(MAX_EVAL_DEPTH);
        let mut anchors = HashMap::new();
        let mut budget = EvalBudget::new();
        let (_, count) = eval_node(&ok_root, &mut anchors, &mut budget)
            .expect("nesting at MAX_EVAL_DEPTH should succeed");
        assert_eq!(count, MAX_EVAL_DEPTH + 1);

        let too_deep = nested_seq_ast(MAX_EVAL_DEPTH + 1);
        let mut anchors = HashMap::new();
        let mut budget = EvalBudget::new();
        let err = eval_node(&too_deep, &mut anchors, &mut budget)
            .expect_err("nesting above MAX_EVAL_DEPTH should fail");
        assert!(
            err.message.contains("nesting depth"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn ast_walks_terminate_cleanly_beyond_max_eval_depth() {
        let deep = nested_seq_ast(MAX_EVAL_DEPTH + 32);
        assert!(unresolved_aliases(&deep).is_empty());

        let doc = ParsedDocument {
            root: Some(deep.clone()),
            value: ConfigValue::Null,
            lines: LineCounter::new(""),
            errors: Vec::new(),
        };
        let _index = AnchorIndex::from_doc(&doc);

        let mut map = HashMap::new();
        build_anchor_map(&deep, &mut map, 0);
        assert!(map.is_empty());
    }

    #[test]
    fn code_frame_clamps_empty_file_and_eof_offsets_without_panicking() {
        // Empty file with offset 0 and out-of-bounds offset.
        let empty = "";
        let empty_lines = LineCounter::new(empty);
        let empty_offsets = OffsetIndex::new(empty);
        assert_eq!(
            locate_and_format_code_frame(empty, &empty_lines, &empty_offsets, 0),
            (1, 1, "1 |\n  | ^".to_string())
        );
        assert_eq!(
            locate_and_format_code_frame(empty, &empty_lines, &empty_offsets, 999),
            (1, 1, "1 |\n  | ^".to_string())
        );

        // Trailing newline EOF offset clamps to final content line without phantom empty line.
        let src = "a: 1\nb: [\n";
        let lines = LineCounter::new(src);
        let offsets = OffsetIndex::new(src);
        let (line, col, frame) = locate_and_format_code_frame(src, &lines, &offsets, 999);
        assert_eq!((line, col), (2, 5));
        assert_eq!(frame, "1 | a: 1\n2 | b: [\n  |     ^");

        // CRLF trailing newline EOF offset strips `\r\n` cleanly.
        let crlf = "a: 1\r\nb: [\r\n";
        let crlf_lines = LineCounter::new(crlf);
        let crlf_offsets = OffsetIndex::new(crlf);
        let (line, col, frame) =
            locate_and_format_code_frame(crlf, &crlf_lines, &crlf_offsets, 999);
        assert_eq!((line, col), (2, 5));
        assert_eq!(frame, "1 | a: 1\n2 | b: [\n  |     ^");
    }

    #[test]
    fn code_frame_aligns_caret_for_utf16_surrogate_pairs_and_multibyte_chars() {
        // '🚀' is 4 UTF-8 bytes and 2 UTF-16 code units.
        let src = "key: \"🚀\" [unclosed\nnext: 2\n";
        let lines = LineCounter::new(src);
        let offsets = OffsetIndex::new(src);
        let bracket_byte = src.find('[').unwrap();
        let bracket_utf16 = src[..bracket_byte].encode_utf16().count();
        assert_eq!(bracket_utf16, 10);

        let (line, col, frame) = locate_and_format_code_frame(src, &lines, &offsets, bracket_utf16);
        assert_eq!((line, col), (1, 11));
        assert_eq!(
            frame,
            "1 | key: \"🚀\" [unclosed\n  |           ^\n2 | next: 2"
        );
    }

    #[test]
    fn scalar_key_eq_matches_scalar_key_string_for_all_variants() {
        let make_scalar = |value: ConfigValue, raw: &str| YamlNode::Scalar {
            value,
            raw_text: raw.to_string(),
            style: YamlScalarStyle::Plain,
            anchor: None,
            range: Utf16Range { start: 0, end: 1 },
        };
        let nodes = vec![
            make_scalar(ConfigValue::String("alpha".into()), "alpha"),
            make_scalar(ConfigValue::Int(0), "0"),
            make_scalar(ConfigValue::Int(-42), "-42"),
            make_scalar(ConfigValue::Int(i64::MIN), "-9223372036854775808"),
            make_scalar(ConfigValue::Float(3.5), "3.5"),
            make_scalar(ConfigValue::Float(1e308), "1e308"),
            make_scalar(ConfigValue::Bool(true), "true"),
            make_scalar(ConfigValue::Bool(false), "false"),
            make_scalar(ConfigValue::Null, "null"),
            make_scalar(ConfigValue::JsExpr("a + b".into()), "a + b"),
            YamlNode::Seq {
                items: Vec::new(),
                raw: false,
                anchor: None,
                range: Utf16Range { start: 0, end: 2 },
            },
        ];

        for node in &nodes {
            let expected = node.scalar_key_string();
            assert!(
                node.scalar_key_eq(&expected),
                "expected match for {expected:?}"
            );
            assert!(
                !node.scalar_key_eq(&format!("{expected}_mismatch")),
                "unexpected match for {expected:?}"
            );
        }
        // Leading zeros / signs must not falsely match canonical integer formatting.
        let one = make_scalar(ConfigValue::Int(1), "1");
        assert!(one.scalar_key_eq("1"));
        assert!(!one.scalar_key_eq("01"));
        assert!(!one.scalar_key_eq("+1"));
    }

    #[test]
    fn duplicate_map_keys_preserve_first_match_wins_with_and_without_index() {
        // Below threshold (unindexed linear scan)
        let small_src = "dup: first\nother: 1\ndup: second\n";
        let small_doc = parse_yaml(small_src);
        let first_val_start = small_src.find("first").unwrap();
        let small_range = seek(&small_doc, &[PathSegment::Key("dup".into())]).unwrap();
        assert_eq!(small_range.start, first_val_start);

        // Above threshold (indexed HashMap lookup)
        let mut large_src = String::new();
        large_src.push_str("dup: first_value\n");
        for i in 0..16 {
            large_src.push_str(&format!("k{i}: {i}\n"));
        }
        large_src.push_str("dup: second_value\n");
        let large_doc = parse_yaml(&large_src);
        if let Some(YamlNode::Map { key_index, .. }) = &large_doc.root {
            assert!(!key_index.is_empty());
        } else {
            panic!("expected root map");
        }
        let expected_start = large_src.find("first_value").unwrap();
        let large_range = seek(&large_doc, &[PathSegment::Key("dup".into())]).unwrap();
        assert_eq!(large_range.start, expected_start);

        // Deserialized (empty key_index) fallback preserves exact same first-match-wins result.
        let wire = postcard::to_allocvec(&large_doc).unwrap();
        let restored: ParsedDocument = postcard::from_bytes(&wire).unwrap();
        assert_eq!(restored.root, large_doc.root);
        if let Some(YamlNode::Map { key_index, .. }) = &restored.root {
            assert!(key_index.is_empty());
        } else {
            panic!("expected restored root map");
        }
        let restored_range = seek(&restored, &[PathSegment::Key("dup".into())]).unwrap();
        assert_eq!(restored_range, large_range);
    }

    #[test]
    fn large_map_seek_and_seek_expr_work_with_indexed_and_deserialized_ast() {
        let mut src = String::new();
        for i in 0..64 {
            src.push_str(&format!("key_{i}: !!js item_{i} + 1\n"));
        }
        let (doc, offsets) = parse_yaml_with_offsets(&src);
        assert!(matches!(offsets, OffsetIndex::Ascii { .. }));
        let anchors = AnchorIndex::from_doc(&doc);

        let wire = postcard::to_allocvec(&doc).unwrap();
        let deserialized: ParsedDocument = postcard::from_bytes(&wire).unwrap();
        assert_eq!(deserialized, doc);

        for i in [0usize, 7, 31, 63] {
            let key = format!("key_{i}");
            let expr = format!("item_{i} + 1");
            let path = [PathSegment::Key(key)];

            let indexed_range = seek_indexed(&doc, &path, &anchors);
            let fallback_range = seek(&deserialized, &path);
            assert_eq!(indexed_range, fallback_range);
            assert!(indexed_range.is_some());

            let indexed_pos = seek_expr_indexed(&src, &doc, &path, &expr, 0, &anchors, &offsets);
            let fallback_pos = seek_expr(&src, &deserialized, &path, &expr, 0);
            assert_eq!(indexed_pos, fallback_pos);
            assert_eq!(indexed_pos, src.find(&expr));
        }

        assert_eq!(
            seek_indexed(&doc, &[PathSegment::Key("missing".into())], &anchors),
            Some(doc.root.as_ref().unwrap().range())
        );
        assert_eq!(
            seek_expr_indexed(
                &src,
                &doc,
                &[PathSegment::Key("missing".into())],
                "x",
                0,
                &anchors,
                &offsets
            ),
            None
        );
    }

    #[test]
    fn offset_index_ascii_and_utf8_parity_including_clamping_and_surrogates() {
        fn build_utf8_reference(content: &str) -> OffsetIndex {
            let mut char_to_utf16 = Vec::with_capacity(content.len() + 1);
            let mut char_to_byte = Vec::with_capacity(content.len() + 1);
            let mut utf16 = 0usize;
            for (byte_idx, ch) in content.char_indices() {
                char_to_utf16.push(utf16);
                char_to_byte.push(byte_idx);
                utf16 += ch.len_utf16();
            }
            char_to_utf16.push(utf16);
            char_to_byte.push(content.len());
            OffsetIndex::Utf8 {
                char_to_utf16,
                char_to_byte,
            }
        }

        // Empty and pure-ASCII inputs take the zero-allocation Ascii variant
        // and match the Utf8 table variant on every lookup, out-of-bounds index,
        // and inverted range.
        for sample in ["", "a: 1\nb: hello\n"] {
            let ascii = OffsetIndex::new(sample);
            assert!(matches!(ascii, OffsetIndex::Ascii { len } if len == sample.len()));
            let reference = build_utf8_reference(sample);

            assert_eq!(ascii.utf16_len(), reference.utf16_len());
            for idx in 0..=(sample.len() + 4) {
                assert_eq!(ascii.utf16_of_char(idx), reference.utf16_of_char(idx));
                assert_eq!(ascii.byte_of_char(idx), reference.byte_of_char(idx));
                assert_eq!(ascii.utf16_of_byte(idx), reference.utf16_of_byte(idx));
                assert_eq!(ascii.byte_of_utf16(idx), reference.byte_of_utf16(idx));
            }
            let ranges = [
                Utf16Range { start: 0, end: 0 },
                Utf16Range {
                    start: 0,
                    end: sample.len(),
                },
                Utf16Range { start: 2, end: 5 },
                Utf16Range { start: 5, end: 2 },
                Utf16Range {
                    start: 100,
                    end: 200,
                },
                Utf16Range {
                    start: 200,
                    end: 100,
                },
            ];
            for r in ranges {
                assert_eq!(
                    ascii.byte_range_of_utf16(r),
                    reference.byte_range_of_utf16(r)
                );
            }
        }

        // Non-ASCII input with multibyte chars and UTF-16 surrogate pairs uses Utf8.
        let unicode = "é🚀z";
        let idx = OffsetIndex::new(unicode);
        assert!(matches!(idx, OffsetIndex::Utf8 { .. }));
        // 'é': 2 UTF-8 bytes, 1 UTF-16 unit
        // '🚀': 4 UTF-8 bytes, 2 UTF-16 units
        // 'z': 1 UTF-8 byte, 1 UTF-16 unit
        assert_eq!(idx.utf16_len(), 4);
        assert_eq!(idx.utf16_of_char(0), 0);
        assert_eq!(idx.utf16_of_char(1), 1);
        assert_eq!(idx.utf16_of_char(2), 3);
        assert_eq!(idx.utf16_of_char(3), 4);
        assert_eq!(idx.utf16_of_char(99), 4);
        assert_eq!(idx.byte_of_utf16(0), 0);
        assert_eq!(idx.byte_of_utf16(1), 2);
        // Mid-surrogate clamps back to start of '🚀'
        assert_eq!(idx.byte_of_utf16(2), 2);
        assert_eq!(idx.byte_of_utf16(3), 6);
        assert_eq!(idx.byte_of_utf16(99), 7);
        // Mid-surrogate end expands to include full '🚀'
        assert_eq!(
            idx.byte_range_of_utf16(Utf16Range { start: 1, end: 2 }),
            (2, 6)
        );
        // Inverted range returns empty slice at start
        assert_eq!(
            idx.byte_range_of_utf16(Utf16Range { start: 3, end: 1 }),
            (6, 6)
        );
    }

    #[test]
    fn empty_line_counter_does_not_panic() {
        let empty = LineCounter {
            line_starts: Vec::new(),
        };
        assert_eq!(empty.line_pos(0), (1, 1));
        assert_eq!(empty.line_pos(10), (1, 11));
    }

    #[test]
    fn dump_yaml_bounds_deeply_nested_values() {
        let mut val = ConfigValue::Int(1);
        for _ in 0..(MAX_EVAL_DEPTH + 16) {
            val = ConfigValue::Array(vec![val]);
        }
        let dumped = dump_yaml(&val);
        assert!(dumped.ends_with('\n'));
        assert!(dumped.contains("null"));
    }

    #[test]
    fn dump_yaml_array_is_byte_identical_to_dump_yaml() {
        // Empty slice
        let empty: Vec<ConfigValue> = Vec::new();
        assert_eq!(
            dump_yaml_array(&empty),
            dump_yaml(&ConfigValue::Array(empty))
        );

        // Rich declaration list with nested objects, arrays, JsExpr, RawValue, Opaque, floats, special strings
        let items = vec![
            ConfigValue::object(vec![
                ("id".into(), ConfigValue::String("alpha".into())),
                ("name".into(), ConfigValue::String("demo: plugin".into())),
                (
                    "config".into(),
                    ConfigValue::object(vec![
                        ("enabled".into(), ConfigValue::Bool(true)),
                        ("count".into(), ConfigValue::Int(42)),
                        ("ratio".into(), ConfigValue::Float(1.5)),
                        ("expr".into(), ConfigValue::JsExpr("a + b".into())),
                        (
                            "raw_obj".into(),
                            ConfigValue::RawValue(Box::new(ConfigValue::object(vec![(
                                "k".into(),
                                ConfigValue::String("null".into()),
                            )]))),
                        ),
                        (
                            "raw_arr".into(),
                            ConfigValue::RawValue(Box::new(ConfigValue::Array(vec![
                                ConfigValue::Int(1),
                                ConfigValue::Int(2),
                            ]))),
                        ),
                        ("opaque".into(), ConfigValue::Opaque(7)),
                        ("empty_arr".into(), ConfigValue::Array(vec![])),
                        ("empty_obj".into(), ConfigValue::object(vec![])),
                    ]),
                ),
            ]),
            ConfigValue::Array(vec![
                ConfigValue::String("nested".into()),
                ConfigValue::Null,
                ConfigValue::Float(f64::NAN),
                ConfigValue::Float(f64::INFINITY),
                ConfigValue::Float(f64::NEG_INFINITY),
            ]),
            ConfigValue::String("line1\nline2".into()),
        ];

        assert_eq!(
            dump_yaml_array(&items),
            dump_yaml(&ConfigValue::Array(items.clone()))
        );

        // Deeply nested values hit the exact same MAX_EVAL_DEPTH boundary
        let mut nested = ConfigValue::Int(1);
        for _ in 0..(MAX_EVAL_DEPTH + 4) {
            nested = ConfigValue::Array(vec![nested]);
        }
        let deep_items = vec![nested];
        assert_eq!(
            dump_yaml_array(&deep_items),
            dump_yaml(&ConfigValue::Array(deep_items.clone()))
        );
    }
}
