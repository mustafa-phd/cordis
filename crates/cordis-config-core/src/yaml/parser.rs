use std::collections::{HashMap, HashSet};

use saphyr_parser::{Event, Parser, ScalarStyle, Span};

use crate::value::ConfigValue;

use super::ast::{
    LineCounter, MAX_EVAL_DEPTH, MapKeyIndex, ParsedDocument, Utf16Range, YamlError, YamlNode,
    YamlScalarStyle,
};
use super::eval::{EvalBudget, eval_node, unresolved_aliases};
use super::offsets::OffsetIndex;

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
            let mut chars = tail[first_q..].char_indices();
            let _ = chars.next(); // skip opening quote
            let mut end_rel = None;
            while let Some((idx, ch)) = chars.next() {
                if style == YamlScalarStyle::DoubleQuoted && ch == '\\' {
                    let _ = chars.next();
                    continue;
                }
                if style == YamlScalarStyle::SingleQuoted && ch == '\'' {
                    if let Some(&(_, '\'')) = chars.clone().peekable().peek() {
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
                if let Some(&(_, '\'')) = chars.peek() {
                    let (_, next_c) = chars.next().unwrap();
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

pub(super) fn format_unresolved_aliases(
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

    // YAML 1.2 core schema integers: decimal, 0o octal, 0x hex (no 0b binary, no leading-0 octal).
    if let Some(oct) = text.strip_prefix("0o") {
        if !oct.is_empty()
            && oct.chars().all(|c| ('0'..='7').contains(&c))
            && let Ok(v) = i64::from_str_radix(oct, 8)
        {
            return ConfigValue::Int(v);
        }
    } else if let Some(hex) = text.strip_prefix("0x") {
        if !hex.is_empty()
            && hex.chars().all(|c| c.is_ascii_hexdigit())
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

pub(super) fn is_yaml12_decimal_int(s: &str) -> bool {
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

pub(super) fn is_yaml12_float(s: &str) -> bool {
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

pub(crate) fn parse_yaml_with_offsets(content: &str) -> (ParsedDocument, OffsetIndex) {
    let lines = LineCounter::new(content);
    let offsets = OffsetIndex::new(content);
    let mut errors: Vec<YamlError> = Vec::new();
    let mut stack: Vec<ContainerFrame> = Vec::new();
    let mut root: Option<YamlNode> = None;
    let mut anchor_id_to_name: HashMap<usize, String> = HashMap::new();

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

        let range = offsets.utf16_range(span);
        match event {
            Event::Nothing
            | Event::StreamStart
            | Event::StreamEnd
            | Event::DocumentStart(_)
            | Event::DocumentEnd => {}
            Event::Alias(anchor_id) => {
                let name = extract_sigil_name(offsets.slice_span(content, span), '*')
                    .or_else(|| anchor_id_to_name.get(&anchor_id).cloned())
                    .unwrap_or_else(|| format!("anchor_{anchor_id}"));
                push_node(YamlNode::Alias { name, range }, &mut stack, &mut root);
            }
            Event::Scalar(text, style, anchor_id, tag) => {
                let yaml_style: YamlScalarStyle = style.into();
                let range = normalize_scalar_range(content, &offsets, span, yaml_style);
                let (anchor, tag_kind) = resolve_anchor_and_tag(
                    anchor_id,
                    tag.as_deref(),
                    span,
                    range,
                    &mut anchor_id_to_name,
                    &mut errors,
                );

                let raw_text = text.into_owned();
                let value = match tag_kind {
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
                    TagKind::None => {
                        if style == ScalarStyle::Plain {
                            resolve_core_scalar(&raw_text)
                        } else {
                            ConfigValue::String(raw_text.clone())
                        }
                    }
                    TagKind::Seq | TagKind::Map | TagKind::Unknown => {
                        ConfigValue::String(raw_text.clone())
                    }
                };

                push_node(
                    YamlNode::Scalar {
                        value,
                        raw_text,
                        style: style.into(),
                        anchor,
                        range,
                    },
                    &mut stack,
                    &mut root,
                );
            }
            Event::SequenceStart(anchor_id, tag) => {
                if stack.len() >= MAX_EVAL_DEPTH {
                    errors.push(YamlError::new(
                        format!("YAML evaluation nesting depth exceeded (limit: {MAX_EVAL_DEPTH})"),
                        range,
                    ));
                    break;
                }
                let (anchor, tag_kind) = resolve_anchor_and_tag(
                    anchor_id,
                    tag.as_deref(),
                    span,
                    range,
                    &mut anchor_id_to_name,
                    &mut errors,
                );
                stack.push(ContainerFrame::Seq {
                    items: Vec::new(),
                    raw: tag_kind == TagKind::Raw,
                    anchor,
                    start: range.start,
                });
            }
            Event::SequenceEnd => {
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
                if stack.len() >= MAX_EVAL_DEPTH {
                    errors.push(YamlError::new(
                        format!("YAML evaluation nesting depth exceeded (limit: {MAX_EVAL_DEPTH})"),
                        range,
                    ));
                    break;
                }
                let (anchor, tag_kind) = resolve_anchor_and_tag(
                    anchor_id,
                    tag.as_deref(),
                    span,
                    range,
                    &mut anchor_id_to_name,
                    &mut errors,
                );
                stack.push(ContainerFrame::Map {
                    entries: Vec::new(),
                    pending_key: None,
                    raw: tag_kind == TagKind::Raw,
                    anchor,
                    start: range.start,
                });
            }
            Event::MappingEnd => {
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

    if let Some(ref root_node) = root {
        errors.extend(unresolved_aliases(root_node));
    }

    let value = match &root {
        Some(node) if errors.is_empty() => {
            let mut anchors = HashMap::new();
            let mut budget = EvalBudget::new();
            match eval_node(node, &mut anchors, &mut budget) {
                Ok((value, _)) => value,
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
