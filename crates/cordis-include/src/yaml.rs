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

#[inline]
fn bsearch_floor(sorted: &[usize], target: usize) -> usize {
    sorted
        .binary_search(&target)
        .unwrap_or_else(|i| i.saturating_sub(1))
}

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
            ScalarStyle::Plain => Self::Plain,
            ScalarStyle::SingleQuoted => Self::SingleQuoted,
            ScalarStyle::DoubleQuoted => Self::DoubleQuoted,
            ScalarStyle::Literal => Self::BlockLiteral,
            ScalarStyle::Folded => Self::BlockFolded,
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
        let (line, col, frame) =
            locate_and_format_code_frame(content, lines, offsets, self.range.start);
        (self.line, self.column, self.code_frame) = (Some(line), Some(col), Some(frame));
    }
}

impl fmt::Display for YamlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.filename.as_deref(), self.line, self.column) {
            (Some(file), Some(l), Some(c)) => write!(f, "{file}:{l}:{c}: {}", self.message)?,
            (Some(file), Some(l), None) => write!(f, "{file}:{l}: {}", self.message)?,
            (Some(file), None, _) => write!(f, "{file}: {}", self.message)?,
            (None, Some(l), Some(c)) => write!(f, "{l}:{c}: {}", self.message)?,
            (None, Some(l), None) => write!(f, "line {l}: {}", self.message)?,
            (None, None, _) => write!(f, "{}", self.message)?,
        }
        if let Some(frame) = self.code_frame.as_deref().filter(|s| !s.is_empty()) {
            write!(f, "\n{frame}")?;
        }
        Ok(())
    }
}

const MAP_INDEX_THRESHOLD: usize = 8;

/// O(1) key-to-entry-index lookup table for `YamlNode::Map`.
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

    #[doc(hidden)]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

struct StackFmtBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> fmt::Write for StackFmtBuf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let b = s.as_bytes();
        if self.len + b.len() > N {
            return Err(fmt::Error);
        }
        self.buf[self.len..self.len + b.len()].copy_from_slice(b);
        self.len += b.len();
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
            Self::Scalar { range, .. }
            | Self::Seq { range, .. }
            | Self::Map { range, .. }
            | Self::Alias { range, .. } => *range,
        }
    }

    #[inline]
    pub fn anchor(&self) -> Option<&str> {
        match self {
            Self::Scalar { anchor, .. } | Self::Seq { anchor, .. } | Self::Map { anchor, .. } => {
                anchor.as_deref()
            }
            Self::Alias { .. } => None,
        }
    }

    pub fn scalar_key_string(&self) -> String {
        match self {
            Self::Scalar {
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

    #[inline]
    pub fn scalar_key_eq(&self, target: &str) -> bool {
        match self {
            Self::Scalar {
                value, raw_text, ..
            } => match value {
                ConfigValue::String(s) => s == target,
                ConfigValue::Int(i) => {
                    let mut buf = StackFmtBuf::<24> {
                        buf: [0; 24],
                        len: 0,
                    };
                    write!(&mut buf, "{i}").is_ok() && &buf.buf[..buf.len] == target.as_bytes()
                }
                ConfigValue::Float(f) => {
                    let mut buf = StackFmtBuf::<64> {
                        buf: [0; 64],
                        len: 0,
                    };
                    if write!(&mut buf, "{f}").is_ok() {
                        &buf.buf[..buf.len] == target.as_bytes()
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
        return key_index.0.get(key).and_then(|&idx| entries.get(idx));
    }
    entries.iter().find(|(k, _)| k.scalar_key_eq(key))
}

/// Line-start index in UTF-16 code units, matching `yaml`'s `LineCounter`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineCounter {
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
        } else {
            let mut utf16 = 0usize;
            for ch in content.chars() {
                utf16 += ch.len_utf16();
                if ch == '\n' {
                    line_starts.push(utf16);
                }
            }
        }
        Self { line_starts }
    }

    #[inline]
    pub fn line_pos(&self, utf16_offset: usize) -> (usize, usize) {
        if self.line_starts.is_empty() {
            return (1, utf16_offset.saturating_add(1));
        }
        let idx = bsearch_floor(&self.line_starts, utf16_offset);
        (
            idx + 1,
            utf16_offset.saturating_sub(self.line_starts[idx]) + 1,
        )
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
    #[doc(hidden)]
    pub fn new(content: &str) -> Self {
        Self::build_with_lines(content).1
    }

    fn build_with_lines(content: &str) -> (LineCounter, Self) {
        if content.is_ascii() {
            return (
                LineCounter::new(content),
                Self::Ascii { len: content.len() },
            );
        }
        let mut line_starts = Vec::with_capacity((content.len() / 24) + 2);
        line_starts.push(0);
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

    #[doc(hidden)]
    #[inline]
    pub fn utf16_len(&self) -> usize {
        match self {
            Self::Ascii { len } => *len,
            Self::Utf8 { char_to_utf16, .. } => *char_to_utf16.last().unwrap_or(&0),
        }
    }

    #[doc(hidden)]
    #[inline]
    pub fn utf16_of_char(&self, char_idx: usize) -> usize {
        match self {
            Self::Ascii { len } => char_idx.min(*len),
            Self::Utf8 { char_to_utf16, .. } => char_to_utf16
                .get(char_idx)
                .copied()
                .unwrap_or_else(|| self.utf16_len()),
        }
    }

    #[doc(hidden)]
    #[inline]
    pub fn byte_of_char(&self, char_idx: usize) -> usize {
        match self {
            Self::Ascii { len } => char_idx.min(*len),
            Self::Utf8 { char_to_byte, .. } => char_to_byte
                .get(char_idx)
                .copied()
                .unwrap_or_else(|| *char_to_byte.last().unwrap_or(&0)),
        }
    }

    #[doc(hidden)]
    #[inline]
    pub fn utf16_of_byte(&self, byte_idx: usize) -> usize {
        match self {
            Self::Ascii { len } => byte_idx.min(*len),
            Self::Utf8 {
                char_to_utf16,
                char_to_byte,
            } => match char_to_byte.binary_search(&byte_idx) {
                Ok(i) => char_to_utf16.get(i).copied().unwrap_or(0),
                Err(i) if i >= char_to_utf16.len() => self.utf16_len(),
                Err(i) => char_to_utf16.get(i.saturating_sub(1)).copied().unwrap_or(0),
            },
        }
    }

    #[doc(hidden)]
    #[inline]
    pub fn byte_of_utf16(&self, utf16_offset: usize) -> usize {
        match self {
            Self::Ascii { len } => utf16_offset.min(*len),
            Self::Utf8 {
                char_to_utf16,
                char_to_byte,
            } => {
                let i = bsearch_floor(char_to_utf16, utf16_offset.min(self.utf16_len()));
                char_to_byte.get(i).copied().unwrap_or(0)
            }
        }
    }

    #[doc(hidden)]
    #[inline]
    pub fn byte_range_of_utf16(&self, range: Utf16Range) -> (usize, usize) {
        let total = self.utf16_len();
        let (su, eu) = (range.start.min(total), range.end.min(total));
        match self {
            Self::Ascii { .. } => (su, eu.max(su)),
            Self::Utf8 {
                char_to_utf16,
                char_to_byte,
            } => {
                let bs = char_to_byte
                    .get(bsearch_floor(char_to_utf16, su))
                    .copied()
                    .unwrap_or(0);
                if su >= eu {
                    return (bs, bs);
                }
                let ec = char_to_utf16
                    .binary_search(&eu)
                    .unwrap_or_else(|i| i.min(char_to_byte.len().saturating_sub(1)));
                (bs, char_to_byte.get(ec).copied().unwrap_or(bs))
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
        &content[start..self.byte_of_char(span.end.index()).max(start)]
    }
}

/// Resolve 1-based `(line, column)` and render a 3-line code frame with a caret (`^`)
/// aligned to the UTF-16 column using O(log N) offset lookups.
#[doc(hidden)]
pub fn locate_and_format_code_frame(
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
    let trailing_nl = total_lines > 1 && lines.line_starts[total_lines - 1] >= total_utf16;
    let last_idx = total_lines - if trailing_nl { 2 } else { 1 };
    let clamped = utf16_offset.min(total_utf16);
    let line_idx = lines.line_pos(clamped).0.saturating_sub(1).min(last_idx);

    let line_slice = |idx: usize| -> &str {
        let su = lines.line_starts[idx].min(total_utf16);
        let eu = lines
            .line_starts
            .get(idx + 1)
            .copied()
            .unwrap_or(total_utf16)
            .min(total_utf16);
        let sb = offsets.byte_of_utf16(su);
        let raw = &content[sb..offsets.byte_of_utf16(eu).max(sb)];
        raw.strip_suffix('\n')
            .unwrap_or(raw)
            .strip_suffix('\r')
            .unwrap_or(raw.strip_suffix('\n').unwrap_or(raw))
    };

    let err_line = line_slice(line_idx);
    let err_len: usize = err_line.chars().map(char::len_utf16).sum();
    let col_zero = clamped
        .saturating_sub(lines.line_starts[line_idx])
        .min(err_len);

    let (start_idx, end_idx) = (line_idx.saturating_sub(1), (line_idx + 1).min(last_idx));
    let width = (end_idx + 1).checked_ilog10().unwrap_or(0) as usize + 1;
    let mut frame = String::new();
    for idx in start_idx..=end_idx {
        if idx > start_idx {
            frame.push('\n');
        }
        let text = if idx == line_idx {
            err_line
        } else {
            line_slice(idx)
        };
        if text.is_empty() {
            let _ = write!(frame, "{:>width$} |", idx + 1);
        } else {
            let _ = write!(frame, "{:>width$} | {text}", idx + 1);
        }
        if idx == line_idx {
            let _ = write!(frame, "\n{:>width$} | ", "");
            let mut consumed = 0usize;
            for ch in err_line.chars() {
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

/// Detect aliases that have no preceding anchor in document order.
pub fn unresolved_aliases(root: &YamlNode) -> Vec<YamlError> {
    let mut seen = HashSet::new();
    let mut unresolved = Vec::new();
    collect_alias_issues(root, &mut seen, &mut unresolved, 0);
    format_unresolved_aliases(unresolved, &seen)
}

fn collect_alias_issues(
    node: &YamlNode,
    seen: &mut HashSet<String>,
    unresolved: &mut Vec<(String, Utf16Range)>,
    depth: usize,
) {
    if let Some(a) = node.anchor() {
        seen.insert(a.to_string());
    }
    match node {
        YamlNode::Alias { name, range } if !seen.contains(name) => {
            unresolved.push((name.clone(), *range));
        }
        YamlNode::Seq { items, .. } if depth < MAX_EVAL_DEPTH => {
            items
                .iter()
                .for_each(|i| collect_alias_issues(i, seen, unresolved, depth + 1));
        }
        YamlNode::Map { entries, .. } if depth < MAX_EVAL_DEPTH => {
            for (k, v) in entries {
                collect_alias_issues(k, seen, unresolved, depth + 1);
                collect_alias_issues(v, seen, unresolved, depth + 1);
            }
        }
        _ => {}
    }
}

#[doc(hidden)]
pub struct EvalBudget {
    remaining_nodes: usize,
    depth: usize,
}

impl Default for EvalBudget {
    fn default() -> Self {
        Self::new()
    }
}

impl EvalBudget {
    #[doc(hidden)]
    #[must_use]
    pub fn new() -> Self {
        Self {
            remaining_nodes: MAX_EVAL_NODES,
            depth: 0,
        }
    }

    #[inline]
    fn charge(&mut self, nodes: usize, range: Utf16Range) -> Result<(), YamlError> {
        self.remaining_nodes = self.remaining_nodes.checked_sub(nodes).ok_or_else(|| {
            YamlError::new(
                format!("YAML evaluation node budget exceeded (limit: {MAX_EVAL_NODES} nodes)"),
                range,
            )
        })?;
        Ok(())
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
}

#[doc(hidden)]
pub fn eval_node(
    node: &YamlNode,
    mut anchors: Option<&mut HashMap<String, (ConfigValue, usize)>>,
    budget: &mut EvalBudget,
) -> Result<(ConfigValue, usize), YamlError> {
    let wrap_raw = |val: ConfigValue, raw: bool| {
        if raw {
            ConfigValue::RawValue(Box::new(val))
        } else {
            val
        }
    };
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
            let mut out = Vec::with_capacity(items.len());
            let mut total = 1usize;
            for item in items {
                match eval_node(item, anchors.as_deref_mut(), budget) {
                    Ok((v, n)) => {
                        total = total.saturating_add(n);
                        out.push(v);
                    }
                    Err(e) => {
                        budget.depth = budget.depth.saturating_sub(1);
                        return Err(e);
                    }
                }
            }
            budget.depth = budget.depth.saturating_sub(1);
            (wrap_raw(ConfigValue::Array(out), *raw), total)
        }
        YamlNode::Map {
            entries,
            raw,
            range,
            ..
        } => {
            budget.charge(1, *range)?;
            budget.enter(*range)?;
            let mut out = Vec::with_capacity(entries.len());
            let mut total = 1usize;
            for (k, v) in entries {
                match eval_node(v, anchors.as_deref_mut(), budget) {
                    Ok((val, n)) => {
                        total = total.saturating_add(n);
                        out.push((k.scalar_key_string(), val));
                    }
                    Err(e) => {
                        budget.depth = budget.depth.saturating_sub(1);
                        return Err(e);
                    }
                }
            }
            budget.depth = budget.depth.saturating_sub(1);
            (wrap_raw(ConfigValue::object(out), *raw), total)
        }
        YamlNode::Alias { name, range } => {
            if let Some((val, n)) = anchors.as_deref().and_then(|m| m.get(name)) {
                budget.charge(*n, *range)?;
                (val.clone(), *n)
            } else {
                budget.charge(1, *range)?;
                (ConfigValue::Null, 1)
            }
        }
    };
    if let (Some(a), Some(map)) = (node.anchor(), anchors) {
        map.insert(a.to_string(), (result.clone(), count));
    }
    Ok((result, count))
}

fn extract_sigil_name(slice: &str, sigil: char) -> Option<String> {
    let rest = &slice[slice.find(sigil)? + sigil.len_utf8()..];
    let name: String = rest
        .chars()
        .take_while(|c| !c.is_whitespace() && !matches!(c, ',' | '[' | ']' | '{' | '}'))
        .collect();
    (!name.is_empty()).then_some(name)
}

fn find_anchor_name(content: &str, offsets: &OffsetIndex, span: Span) -> Option<String> {
    if let Some(name) = extract_sigil_name(offsets.slice_span(content, span), '&') {
        return Some(name);
    }
    let mut prefix = content[..offsets.byte_of_char(span.start.index())].trim_end();
    while let Some(ws) = prefix.rfind(char::is_whitespace) {
        let tok = &prefix[ws + 1..];
        if tok.starts_with('&') {
            return extract_sigil_name(tok, '&');
        }
        if tok.starts_with('!') {
            prefix = prefix[..ws].trim_end();
            continue;
        }
        break;
    }
    if prefix.starts_with('&') {
        return extract_sigil_name(prefix, '&');
    }
    let cand = &prefix[prefix.rfind('&')?..];
    (!cand.contains('\n') || cand.split_whitespace().count() <= 2)
        .then(|| extract_sigil_name(cand, '&'))
        .flatten()
}

fn normalize_scalar_range(
    content: &str,
    offsets: &OffsetIndex,
    span: Span,
    style: YamlScalarStyle,
) -> Utf16Range {
    let range = offsets.utf16_range(span);
    let quote = match style {
        YamlScalarStyle::DoubleQuoted => '"',
        YamlScalarStyle::SingleQuoted => '\'',
        _ => return range,
    };
    let sb = offsets.byte_of_char(span.start.index());
    let tail = &content[sb..];
    let Some(fq) = tail.find(quote) else {
        return range;
    };
    let mut chars = tail[fq..].char_indices().peekable();
    chars.next();
    while let Some((idx, ch)) = chars.next() {
        if (style == YamlScalarStyle::DoubleQuoted && ch == '\\')
            || (style == YamlScalarStyle::SingleQuoted
                && ch == '\''
                && matches!(chars.peek(), Some(&(_, '\''))))
        {
            chars.next();
        } else if ch == quote {
            return Utf16Range {
                start: offsets.utf16_of_byte(sb + fq),
                end: offsets.utf16_of_byte(sb + fq + idx + ch.len_utf8()),
            };
        }
    }
    range
}

fn scan_unresolved_aliases_lexically(content: &str) -> Vec<YamlError> {
    let (mut seen, mut unresolved) = (HashSet::new(), Vec::new());
    let mut chars = content.char_indices().peekable();
    let (mut in_single, mut in_double, mut in_comment, mut pos) = (false, false, false, 0usize);

    while let Some((bi, ch)) = chars.next() {
        let step = ch.len_utf16();
        if in_comment {
            in_comment = ch != '\n';
        } else if in_single {
            if ch == '\'' {
                if matches!(chars.peek(), Some(&(_, '\'')))
                    && let Some((_, nc)) = chars.next()
                {
                    pos += step + nc.len_utf16();
                    continue;
                }
                in_single = false;
            }
        } else if in_double {
            if ch == '\\' {
                if let Some((_, nc)) = chars.next() {
                    pos += step + nc.len_utf16();
                    continue;
                }
            } else if ch == '"' {
                in_double = false;
            }
        } else {
            let prev = content[..bi].chars().next_back();
            match ch {
                '\'' => in_single = true,
                '"' => in_double = true,
                '#' if prev.is_none_or(char::is_whitespace) => in_comment = true,
                '&' | '*'
                    if prev.is_none_or(|c| {
                        c.is_whitespace() || matches!(c, '[' | '{' | ',' | ':')
                    }) =>
                {
                    let start = pos;
                    pos += step;
                    let mut name = String::new();
                    while let Some(&(_, nc)) = chars.peek() {
                        if nc.is_whitespace() || matches!(nc, ',' | '[' | ']' | '{' | '}' | ':') {
                            break;
                        }
                        name.push(nc);
                        pos += nc.len_utf16();
                        chars.next();
                    }
                    if !name.is_empty() {
                        if ch == '&' {
                            seen.insert(name);
                        } else if !seen.contains(&name) {
                            unresolved.push((name, Utf16Range { start, end: pos }));
                        }
                    }
                    continue;
                }
                _ => {}
            }
        }
        pos += step;
    }
    format_unresolved_aliases(unresolved, &seen)
}

fn format_unresolved_aliases(
    unresolved: Vec<(String, Utf16Range)>,
    seen: &HashSet<String>,
) -> Vec<YamlError> {
    unresolved
        .into_iter()
        .map(|(name, range)| {
            let msg = if seen.contains(&name) {
                format!("Alias *{name} must follow its anchor")
            } else {
                format!("Unresolved alias: *{name}")
            };
            YamlError::new(msg, range)
        })
        .collect()
}

/// Resolve a plain scalar using YAML 1.2 core schema (ignoring YAML 1.1 extensions).
pub fn resolve_core_scalar(text: &str) -> ConfigValue {
    match text {
        "" | "null" | "Null" | "NULL" | "~" => return ConfigValue::Null,
        "true" | "True" | "TRUE" => return ConfigValue::Bool(true),
        "false" | "False" | "FALSE" => return ConfigValue::Bool(false),
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => {
            return ConfigValue::Float(f64::INFINITY);
        }
        "-.inf" | "-.Inf" | "-.INF" => return ConfigValue::Float(f64::NEG_INFINITY),
        ".nan" | ".NaN" | ".NAN" => return ConfigValue::Float(f64::NAN),
        _ => {}
    }
    if !matches!(text.as_bytes()[0], b'0'..=b'9' | b'+' | b'-' | b'.') {
        return ConfigValue::String(text.to_string());
    }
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
    let b = s.as_bytes();
    let start = usize::from(matches!(b.first(), Some(b'+' | b'-')));
    start < b.len() && b[start..].iter().all(u8::is_ascii_digit)
}

#[inline]
fn is_yaml12_float(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = usize::from(matches!(b.first(), Some(b'+' | b'-')));
    let d1 = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    let has_d1 = i > d1;
    let (mut has_dot, mut has_d2) = (false, false);
    if b.get(i) == Some(&b'.') {
        has_dot = true;
        i += 1;
        let d2 = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        has_d2 = i > d2;
    }
    if !has_d1 && !has_d2 {
        return false;
    }
    let mut has_exp = false;
    if matches!(b.get(i), Some(b'e' | b'E')) {
        has_exp = true;
        i += 1;
        if matches!(b.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        let e = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == e {
            return false;
        }
    }
    i == b.len() && (has_dot || has_exp)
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

fn classify_tag(tag: Option<&saphyr_parser::Tag>) -> TagKind {
    let Some(t) = tag else {
        return TagKind::None;
    };
    if t.handle != "tag:yaml.org,2002:" {
        return TagKind::Unknown;
    }
    match t.suffix.as_str() {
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

/// Parse YAML (or JSON as YAML 1.2) into a `ParsedDocument`.
pub fn parse_yaml(content: &str) -> ParsedDocument {
    parse_yaml_with_offsets(content).0
}

/// Parse YAML (or JSON as YAML 1.2) into a `ParsedDocument` alongside a precomputed [`OffsetIndex`].
pub fn parse_yaml_with_offsets(content: &str) -> (ParsedDocument, OffsetIndex) {
    let (lines, offsets) = OffsetIndex::build_with_lines(content);
    let mut errors = Vec::new();
    let mut stack: Vec<ContainerFrame> = Vec::with_capacity(8);
    let mut root: Option<YamlNode> = None;
    let mut anchor_names: HashMap<usize, String> = HashMap::new();
    let mut has_aliases = false;

    let push_node = |node: YamlNode,
                     stack: &mut Vec<ContainerFrame>,
                     root: &mut Option<YamlNode>| match stack.last_mut() {
        Some(ContainerFrame::Seq { items, .. }) => items.push(node),
        Some(ContainerFrame::Map {
            entries,
            pending_key,
            ..
        }) => {
            if let Some(key) = pending_key.take() {
                entries.push((key, node));
            } else {
                *pending_key = Some(node);
            }
        }
        None => *root = Some(node),
    };

    let resolve_meta = |aid: usize,
                        tag: Option<&saphyr_parser::Tag>,
                        span: Span,
                        range: Utf16Range,
                        anchor_names: &mut HashMap<usize, String>,
                        errors: &mut Vec<YamlError>| {
        let anchor = (aid != 0).then(|| {
            let name = find_anchor_name(content, &offsets, span)
                .unwrap_or_else(|| format!("anchor_{aid}"));
            anchor_names.insert(aid, name.clone());
            name
        });
        let kind = classify_tag(tag);
        if kind == TagKind::Unknown {
            let s = tag
                .map(|t| format!("{}{}", t.handle, t.suffix))
                .unwrap_or_default();
            errors.push(YamlError::new(format!("Unresolved tag: {s}"), range));
        }
        (anchor, kind)
    };

    for item in Parser::new_from_str(content) {
        let (event, span) = match item {
            Ok(pair) => pair,
            Err(err) => {
                if err.info().contains("unknown anchor") {
                    let alias_errs = scan_unresolved_aliases_lexically(content);
                    if !alias_errs.is_empty() {
                        errors.extend(alias_errs);
                        break;
                    }
                }
                let pos = offsets.utf16_of_char(err.marker().index());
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
            Event::Alias(aid) => {
                has_aliases = true;
                let range = offsets.utf16_range(span);
                let name = extract_sigil_name(offsets.slice_span(content, span), '*')
                    .or_else(|| anchor_names.get(&aid).cloned())
                    .unwrap_or_else(|| format!("anchor_{aid}"));
                push_node(YamlNode::Alias { name, range }, &mut stack, &mut root);
            }
            Event::Scalar(text, style, aid, tag) => {
                let yaml_style: YamlScalarStyle = style.into();
                let range = normalize_scalar_range(content, &offsets, span, yaml_style);
                let (anchor, kind) = if aid == 0 && tag.is_none() {
                    (None, TagKind::None)
                } else {
                    resolve_meta(
                        aid,
                        tag.as_deref(),
                        span,
                        range,
                        &mut anchor_names,
                        &mut errors,
                    )
                };
                let raw_text = text.into_owned();
                let value = match kind {
                    TagKind::None if style == ScalarStyle::Plain => resolve_core_scalar(&raw_text),
                    TagKind::Js => ConfigValue::JsExpr(raw_text.clone()),
                    TagKind::Raw => {
                        ConfigValue::RawValue(Box::new(ConfigValue::String(raw_text.clone())))
                    }
                    TagKind::Null => ConfigValue::Null,
                    TagKind::Bool => match raw_text.as_str() {
                        "true" | "True" | "TRUE" => ConfigValue::Bool(true),
                        "false" | "False" | "FALSE" => ConfigValue::Bool(false),
                        _ => ConfigValue::String(raw_text.clone()),
                    },
                    TagKind::Int | TagKind::Float => resolve_core_scalar(&raw_text),
                    _ => ConfigValue::String(raw_text.clone()),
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
            Event::SequenceStart(aid, ref tag) | Event::MappingStart(aid, ref tag) => {
                let is_seq = matches!(event, Event::SequenceStart(..));
                let range = offsets.utf16_range(span);
                if stack.len() >= MAX_EVAL_DEPTH {
                    errors.push(YamlError::new(
                        format!("YAML evaluation nesting depth exceeded (limit: {MAX_EVAL_DEPTH})"),
                        range,
                    ));
                    break;
                }
                let (anchor, kind) = if aid == 0 && tag.is_none() {
                    (None, TagKind::None)
                } else {
                    resolve_meta(
                        aid,
                        tag.as_deref(),
                        span,
                        range,
                        &mut anchor_names,
                        &mut errors,
                    )
                };
                let raw = kind == TagKind::Raw;
                stack.push(if is_seq {
                    ContainerFrame::Seq {
                        items: Vec::new(),
                        raw,
                        anchor,
                        start: range.start,
                    }
                } else {
                    ContainerFrame::Map {
                        entries: Vec::new(),
                        pending_key: None,
                        raw,
                        anchor,
                        start: range.start,
                    }
                });
            }
            Event::SequenceEnd | Event::MappingEnd => {
                let end = offsets.utf16_range(span).end;
                let node = match (event, stack.pop()) {
                    (
                        Event::SequenceEnd,
                        Some(ContainerFrame::Seq {
                            items,
                            raw,
                            anchor,
                            start,
                        }),
                    ) => Some(YamlNode::Seq {
                        items,
                        raw,
                        anchor,
                        range: Utf16Range {
                            start,
                            end: end.max(start),
                        },
                    }),
                    (
                        Event::MappingEnd,
                        Some(ContainerFrame::Map {
                            entries,
                            raw,
                            anchor,
                            start,
                            ..
                        }),
                    ) => {
                        let key_index = MapKeyIndex::build(&entries);
                        Some(YamlNode::Map {
                            entries,
                            key_index,
                            raw,
                            anchor,
                            range: Utf16Range {
                                start,
                                end: end.max(start),
                            },
                        })
                    }
                    _ => None,
                };
                if let Some(n) = node {
                    push_node(n, &mut stack, &mut root);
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
            let res = if anchor_names.is_empty() && !has_aliases {
                eval_node(node, None, &mut budget)
            } else {
                let mut anchors = HashMap::with_capacity(anchor_names.len());
                eval_node(node, Some(&mut anchors), &mut budget)
            };
            match res {
                Ok((v, _)) => v,
                Err(e) => {
                    errors.push(e);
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

/// Serialize a `ConfigValue` into YAML with `!!js` and `!!raw` tags.
pub fn dump_yaml(value: &ConfigValue) -> String {
    let mut out = String::with_capacity(128);
    write_yaml_value(value, 0, 0, &mut out);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Serialize a slice of [`ConfigValue`] items as a root YAML sequence without cloning.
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
    let b = s.as_bytes();
    if b.is_empty()
        || !matches!(resolve_core_scalar(s), ConfigValue::String(_))
        || s.starts_with("0x")
        || s.starts_with("0o")
        || matches!(b[0], b' ' | b'\t')
        || matches!(b[b.len() - 1], b' ' | b'\t' | b':')
        || matches!(
            b[0],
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
        )
    {
        return true;
    }
    b.iter().any(|&c| c < 0x20 || c == b'#') || s.contains(": ")
}

fn write_yaml_string(s: &str, out: &mut String) {
    if !needs_quotes(s) {
        out.push_str(s);
        return;
    }
    let has_ctrl = s.as_bytes().iter().any(|&b| b < 0x20 || b == 0x7f);
    if !has_ctrl && !s.contains('\'') {
        let _ = write!(out, "'{s}'");
        return;
    }
    if !has_ctrl && !s.contains('"') {
        let _ = write!(out, "\"{s}\"");
        return;
    }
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
        ConfigValue::Array(a) => a.is_empty(),
        ConfigValue::Object(o) => o.is_empty(),
        ConfigValue::RawValue(inner) => is_inline_scalar(inner),
        _ => true,
    }
}

#[inline]
fn is_raw_block(val: &ConfigValue) -> bool {
    matches!(
        val,
        ConfigValue::RawValue(inner)
            if matches!(inner.as_ref(), ConfigValue::Array(a) if !a.is_empty())
                || matches!(inner.as_ref(), ConfigValue::Object(o) if !o.is_empty())
    )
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
        ConfigValue::Float(f) if f.is_nan() => out.push_str(".nan"),
        ConfigValue::Float(f) if f.is_infinite() => {
            out.push_str(if f.is_sign_negative() {
                "-.inf"
            } else {
                ".inf"
            });
        }
        ConfigValue::Float(f) => {
            let _ = write!(out, "{f}");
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
                write_yaml_map(entries, indent, depth + 1, false, out);
            }
            other => {
                out.push_str("!!raw ");
                write_yaml_value(other, indent, depth + 1, out);
            }
        },
        ConfigValue::Array(items) if items.is_empty() => out.push_str("[]"),
        ConfigValue::Array(items) => write_yaml_seq(items, indent, depth + 1, out),
        ConfigValue::Object(entries) if entries.is_empty() => out.push_str("{}"),
        ConfigValue::Object(entries) => write_yaml_map(entries, indent, depth + 1, false, out),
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
                write_yaml_map(entries, indent + 2, depth + 1, true, out);
            }
            ConfigValue::Array(sub) if !sub.is_empty() => {
                out.push_str("-\n");
                write_yaml_seq(sub, indent + 2, depth + 1, out);
            }
            _ => {
                out.push_str("- ");
                write_yaml_value(item, indent + 2, depth + 1, out);
            }
        }
    }
}

fn write_yaml_map(
    entries: &[(String, ConfigValue)],
    indent: usize,
    depth: usize,
    after_dash: bool,
    out: &mut String,
) {
    for (idx, (key, val)) in entries.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
            write_indent(indent, out);
        } else if !after_dash {
            write_indent(indent, out);
        }
        write_yaml_string(key, out);
        out.push(':');
        out.push(if is_raw_block(val) || is_inline_scalar(val) {
            ' '
        } else {
            '\n'
        });
        write_yaml_value(val, indent + 2, depth + 1, out);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnchorStep {
    SeqItem(usize),
    MapKey(usize),
    MapValue(usize),
}

/// Safe owned index mapping anchor names to child index paths in `ParsedDocument::root`.
#[doc(hidden)]
#[derive(Debug, Clone, Default)]
pub struct AnchorIndex {
    anchors: HashMap<String, Vec<AnchorStep>>,
}

impl AnchorIndex {
    #[doc(hidden)]
    pub fn from_doc(doc: &ParsedDocument) -> Self {
        let mut index = Self::default();
        if let Some(ref root) = doc.root {
            index.collect(root, &mut Vec::new());
        }
        index
    }

    fn collect(&mut self, node: &YamlNode, path: &mut Vec<AnchorStep>) {
        if let Some(a) = node.anchor() {
            self.anchors.insert(a.to_string(), path.clone());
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
            _ => {}
        }
    }

    fn get<'a>(&self, root: &'a YamlNode, name: &str) -> Option<&'a YamlNode> {
        let mut node = root;
        for &step in self.anchors.get(name)? {
            node = match (node, step) {
                (YamlNode::Seq { items, .. }, AnchorStep::SeqItem(i)) => items.get(i)?,
                (YamlNode::Map { entries, .. }, AnchorStep::MapKey(i)) => &entries.get(i)?.0,
                (YamlNode::Map { entries, .. }, AnchorStep::MapValue(i)) => &entries.get(i)?.1,
                _ => return None,
            };
        }
        Some(node)
    }
}

#[doc(hidden)]
pub fn build_anchor_map<'a>(
    node: &'a YamlNode,
    map: &mut HashMap<&'a str, &'a YamlNode>,
    depth: usize,
) {
    if let Some(a) = node.anchor() {
        map.insert(a, node);
    }
    if depth >= MAX_EVAL_DEPTH {
        return;
    }
    match node {
        YamlNode::Seq { items, .. } => {
            items
                .iter()
                .for_each(|i| build_anchor_map(i, map, depth + 1));
        }
        YamlNode::Map { entries, .. } => {
            for (k, v) in entries {
                build_anchor_map(k, map, depth + 1);
                build_anchor_map(v, map, depth + 1);
            }
        }
        _ => {}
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
    for _ in 0..64 {
        let YamlNode::Alias { name, .. } = node else {
            break;
        };
        let target = match resolver {
            AnchorResolver::Lazy { root, map } => map
                .get_or_insert_with(|| {
                    let mut m = HashMap::new();
                    build_anchor_map(root, &mut m, 0);
                    m
                })
                .get(name.as_str())
                .copied(),
            AnchorResolver::Indexed { root, index } => index.get(root, name),
        };
        let Some(t) = target else { break };
        node = t;
    }
    node
}

fn walk<'a>(
    root: &'a YamlNode,
    path: &[PathSegment],
    mut resolver: AnchorResolver<'a>,
) -> (&'a YamlNode, Option<Utf16Range>, bool) {
    let (mut node, mut anchor, mut complete) = (root, Some(root.range()), true);
    for seg in path {
        node = resolve_alias(node, &mut resolver);
        let key: Cow<'_, str> = match seg {
            PathSegment::Key(k) => Cow::Borrowed(k.as_str()),
            PathSegment::Index(_) if matches!(node, YamlNode::Seq { .. }) => Cow::Borrowed(""),
            PathSegment::Index(i) => Cow::Owned(i.to_string()),
        };
        if let YamlNode::Map { entries, .. } = node
            && key.as_ref() != "__rawValue"
            && entries.len() == 1
            && entries[0].0.scalar_key_eq("__rawValue")
        {
            node = resolve_alias(&entries[0].1, &mut resolver);
        }
        match node {
            YamlNode::Map {
                entries, key_index, ..
            } => {
                let Some((k, v)) = find_map_entry(entries, key_index, key.as_ref()) else {
                    complete = false;
                    break;
                };
                (node, anchor) = (v, Some(k.range()));
            }
            YamlNode::Seq { items, .. } => {
                let idx = match seg {
                    PathSegment::Index(i) => Some(*i),
                    PathSegment::Key(k) => k.parse().ok(),
                };
                let Some(item) = idx.and_then(|i| items.get(i)) else {
                    complete = false;
                    break;
                };
                (node, anchor) = (item, Some(item.range()));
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
    (node, anchor, complete)
}

/// Locate the UTF-16 range of `path` in `doc`.
pub fn seek(doc: &ParsedDocument, path: &[PathSegment]) -> Option<Utf16Range> {
    let root = doc.root.as_ref()?;
    walk(root, path, AnchorResolver::Lazy { root, map: None }).1
}

#[doc(hidden)]
pub fn seek_indexed(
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
    .1
}

#[inline]
fn is_blank(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\r')
}

fn decode_yaml_escape(next: char) -> Option<char> {
    Some(match next {
        '0' => '\0',
        'a' => '\x07',
        'b' => '\x08',
        't' | '\t' => '\t',
        'n' => '\n',
        'v' => '\x0b',
        'f' => '\x0c',
        'r' => '\r',
        'e' => '\x1b',
        ' ' | '"' | '/' | '\\' => next,
        'N' => '\u{0085}',
        '_' => '\u{00a0}',
        'L' => '\u{2028}',
        'P' => '\u{2029}',
        _ => return None,
    })
}

fn locate_utf16_byte_slice(
    content: &str,
    range: Utf16Range,
) -> Option<(&str, usize, usize, usize)> {
    if range.start >= range.end {
        return None;
    }
    let (mut pos, mut bs, mut su, mut be) = (0usize, None, 0usize, content.len());
    for (bi, ch) in content.char_indices() {
        let next = pos + ch.len_utf16();
        if bs.is_none() && next > range.start {
            (bs, su) = (Some(bi), pos);
        }
        if next >= range.end {
            (be, pos) = (bi + ch.len_utf8(), next);
            break;
        }
        pos = next;
    }
    let (cs, ce) = (range.start.min(pos), range.end.min(pos));
    (cs < ce).then_some((&content[bs?..be], su, cs, ce))
}

fn scan_scalar_utf16_slice(
    slice: &str,
    slice_utf16_start: usize,
    range_start: usize,
    range_end: usize,
    style: YamlScalarStyle,
) -> Vec<usize> {
    let all: Vec<u16> = slice.encode_utf16().collect();
    let ls = range_start.saturating_sub(slice_utf16_start).min(all.len());
    let le = range_end.saturating_sub(slice_utf16_start).min(all.len());
    let u16s = &all[ls..le];
    let base = slice_utf16_start + ls;
    let (mut units, mut i, mut stop) = (Vec::new(), 0usize, u16s.len());

    match style {
        YamlScalarStyle::BlockLiteral | YamlScalarStyle::BlockFolded
            if i < stop && matches!(u16s[i], 0x7c | 0x3e) =>
        {
            let Some(p) = u16s[i..stop].iter().position(|&u| u == b'\n' as u16) else {
                return units;
            };
            i += p;
        }
        YamlScalarStyle::DoubleQuoted | YamlScalarStyle::SingleQuoted if stop >= i + 2 => {
            i += 1;
            stop -= 1;
        }
        _ => {}
    }

    while i < stop {
        let code = u16s[i];
        if style == YamlScalarStyle::DoubleQuoted && code == b'\\' as u16 && i + 1 < stop {
            let nc = char::from_u32(u16s[i + 1] as u32).unwrap_or('\0');
            let hex_len = match nc {
                'x' => Some(2),
                'u' => Some(4),
                'U' => Some(8),
                _ => None,
            };
            let decoded = if let Some(len) = hex_len {
                (i + 2 + len <= stop)
                    .then(|| {
                        u16s[i + 2..i + 2 + len].iter().try_fold(0u32, |acc, &u| {
                            let d = match u {
                                0x30..=0x39 => u - 0x30,
                                0x41..=0x46 => u - 0x41 + 10,
                                0x61..=0x66 => u - 0x61 + 10,
                                _ => return None,
                            };
                            Some((acc << 4) | d as u32)
                        })
                    })
                    .flatten()
                    .and_then(char::from_u32)
            } else {
                decode_yaml_escape(nc)
            };
            if let Some(dc) = decoded {
                for &u in dc.encode_utf16(&mut [0u16; 2]).iter() {
                    if char::from_u32(u as u32).is_none_or(|c| !is_blank(c)) {
                        units.push(base + i);
                    }
                }
            }
            i += 2 + hex_len.unwrap_or(0);
        } else if style == YamlScalarStyle::SingleQuoted
            && code == b'\'' as u16
            && u16s.get(i + 1) == Some(&(b'\'' as u16))
            && i + 1 < stop
        {
            units.push(base + i);
            i += 2;
        } else {
            if char::from_u32(code as u32).is_none_or(|c| !is_blank(c)) {
                units.push(base + i);
            }
            i += 1;
        }
    }
    units
}

/// Scan the UTF-16 offsets of each non-blank UTF-16 code unit in a scalar token.
pub fn scan_scalar_utf16(content: &str, range: Utf16Range, style: YamlScalarStyle) -> Vec<usize> {
    locate_utf16_byte_slice(content, range)
        .map(|(s, su, cs, ce)| scan_scalar_utf16_slice(s, su, cs, ce, style))
        .unwrap_or_default()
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
    let (mut node, _, complete) = walk(root, path, resolver);
    if !complete {
        return None;
    }
    if let YamlNode::Map {
        entries, key_index, ..
    } = node
        && let Some((_, v)) = find_map_entry(entries, key_index, "__jsExpr")
        && matches!(v, YamlNode::Scalar { .. })
    {
        node = v;
    }
    let YamlNode::Scalar {
        value,
        raw_text,
        style,
        range,
        ..
    } = node
    else {
        return None;
    };
    let expr_text = match value {
        ConfigValue::JsExpr(s) | ConfigValue::String(s) => s.as_str(),
        _ => raw_text.as_str(),
    };
    if expr_text != expr {
        return None;
    }
    let (mut rank, mut total) = (0usize, 0usize);
    for (idx, code) in expr_text.encode_utf16().enumerate() {
        if !char::from_u32(code as u32).is_some_and(is_blank) {
            rank += usize::from(idx < offset);
            total += 1;
        }
    }
    let units = match offsets {
        Some(o) => {
            let tot = o.utf16_len();
            let (su, eu) = (range.start.min(tot), range.end.min(tot));
            if su >= eu {
                Vec::new()
            } else {
                let (bs, be) = o.byte_range_of_utf16(Utf16Range { start: su, end: eu });
                scan_scalar_utf16_slice(&content[bs..be], o.utf16_of_byte(bs), su, eu, *style)
            }
        }
        None => scan_scalar_utf16(content, *range, *style),
    };
    Some(if units.len() != total || rank >= total {
        range.start
    } else {
        units[rank]
    })
}

/// The UTF-16 offset of the `offset`-th UTF-16 code unit of the expression `expr` at `path`.
pub fn seek_expr(
    content: &str,
    doc: &ParsedDocument,
    path: &[PathSegment],
    expr: &str,
    offset: usize,
) -> Option<usize> {
    seek_expr_inner(content, doc, path, expr, offset, None, None)
}

#[doc(hidden)]
pub fn seek_expr_indexed(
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
