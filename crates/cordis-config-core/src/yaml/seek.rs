use std::collections::HashMap;

use crate::value::{ConfigValue, PathSegment};

use super::ast::{
    MAX_EVAL_DEPTH, ParsedDocument, Utf16Range, YamlNode, YamlScalarStyle, find_map_entry,
};
use super::offsets::OffsetIndex;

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

pub(super) fn build_anchor_map<'a>(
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
        let key_str = seg.as_str_key();
        if let YamlNode::Map { entries, .. } = node
            && key_str != "__rawValue"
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
                    let hex_str: String = units_utf16[index + 2..index + 2 + len]
                        .iter()
                        .filter_map(|&u| char::from_u32(u as u32))
                        .collect();
                    u32::from_str_radix(&hex_str, 16)
                        .ok()
                        .and_then(char::from_u32)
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

pub(crate) fn seek_expr_with_offsets(
    content: &str,
    doc: &ParsedDocument,
    path: &[PathSegment],
    expr: &str,
    offset: usize,
    offsets: &OffsetIndex,
) -> Option<usize> {
    seek_expr_inner(content, doc, path, expr, offset, None, Some(offsets))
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
