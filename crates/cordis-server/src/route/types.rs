use std::borrow::Cow;
use std::collections::BTreeMap;

use crate::error::ServerError;
use crate::protocol::RoutePatternDescriptor;

use super::matcher::match_complex_tokens;
use super::radix::{match_radix_branch, strip_optional_trailing_slash};

/// Maximum nesting depth allowed for `{...}` optional groups in a route pattern.
pub(super) const MAX_GROUP_DEPTH: usize = 32;

/// Maximum number of expanded optional-group branches allowed per route pattern.
pub const MAX_COMBINATIONS: usize = 256;

/// Extracted route parameters from a matched HTTP or WebSocket route.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteParams {
    /// Named parameters extracted from a matched portable route pattern.
    pub named: BTreeMap<String, String>,
}

impl RouteParams {
    /// Looks up a named parameter.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.named.get(name).map(String::as_str)
    }
}

/// Validates that a URL pathname contains only well-formed `%XX` percent-escapes
/// encoding valid UTF-8, matching JavaScript `decodeURI(path)`.
pub fn is_encoded(path: &str) -> bool {
    decode_uri_component(path).is_some()
}

/// Decodes `%XX` percent-escapes into UTF-8 while preserving `+` literally,
/// matching JavaScript `decodeURIComponent`.
///
/// Returns `None` if a `%` escape is truncated, contains non-hex digits,
/// or produces invalid UTF-8 bytes (for example when a route literal splits
/// a multi-byte UTF-8 percent-escape sequence at a capture boundary).
pub fn decode_uri_component(input: &str) -> Option<String> {
    crate::http_util::decode_percent_strict(input)
}

/// Route path specification accepted by route registration methods.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutePath {
    /// Portable `path-to-regexp` string pattern (e.g. `"/users/:id"`, `"{/*path}"`).
    String(String),
}

impl RoutePath {
    /// Returns the raw string pattern.
    pub fn as_str(&self) -> &str {
        match self {
            Self::String(s) => s,
        }
    }
}

impl From<&str> for RoutePath {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl From<String> for RoutePath {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum RawToken {
    Text(String),
    Param(String),
    Wildcard(String),
    Group(Vec<RawToken>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum FlatToken {
    Text { lower: String },
    Param(String),
    Wildcard(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum RadixSegment {
    Static(String),
    Param(String),
    Wildcard(String),
}

#[derive(Debug, Clone)]
pub(super) enum CompiledBranch {
    Static {
        lower_path: String,
        prefix: Option<String>,
    },
    Radix {
        segments: Vec<RadixSegment>,
        prefix: Option<String>,
    },
    Complex {
        tokens: Vec<FlatToken>,
        prefix: String,
    },
}

#[inline]
pub(super) fn ascii_lowercase_cow(s: &str) -> Cow<'_, str> {
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(s.to_ascii_lowercase())
    } else {
        Cow::Borrowed(s)
    }
}

/// Compiled zero-regex representation of a portable string route pattern.
#[derive(Debug, Clone)]
pub struct CompiledRoute {
    pattern: RoutePatternDescriptor,
    pub(super) branches: Vec<CompiledBranch>,
}

impl CompiledRoute {
    /// Compiles a portable string route path with an optional case-sensitive intercept prefix.
    pub fn compile(path: &RoutePath, prefix: &str) -> Result<Self, ServerError> {
        match path {
            RoutePath::String(pattern) => compile_string_route(prefix, pattern),
        }
    }

    /// Returns the serializable [`RoutePatternDescriptor`] for this route.
    pub fn pattern(&self) -> &RoutePatternDescriptor {
        &self.pattern
    }

    /// Matches `pathname` against this route's compiled branches,
    /// decoding captured parameters with `decodeURIComponent`.
    pub fn match_path(&self, pathname: &str) -> Option<RouteParams> {
        let lower_path = ascii_lowercase_cow(pathname);
        let trimmed_lower = strip_optional_trailing_slash(lower_path.as_ref());

        for branch in &self.branches {
            match branch {
                CompiledBranch::Static {
                    lower_path: target,
                    prefix,
                } => {
                    if target == lower_path.as_ref() || trimmed_lower.is_some_and(|t| t == target) {
                        if let Some(pref) = prefix
                            && !pathname.starts_with(pref.as_str())
                        {
                            continue;
                        }
                        return Some(RouteParams::default());
                    }
                }
                CompiledBranch::Radix { segments, prefix } => {
                    if let Some(params) = match_radix_branch(
                        pathname,
                        lower_path.as_ref(),
                        segments,
                        prefix.as_deref(),
                    ) {
                        return Some(params);
                    }
                }
                CompiledBranch::Complex { tokens, prefix } => {
                    if let Some(params) = match_complex_tokens(pathname, prefix, tokens) {
                        return Some(params);
                    }
                }
            }
        }
        None
    }
}

/// A matched route entry returned by [`RouteIndex::match_path`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteMatch<T> {
    pub route: T,
    pub params: RouteParams,
}

fn compile_string_route(prefix: &str, pattern: &str) -> Result<CompiledRoute, ServerError> {
    let raw_tokens = parse_pattern(pattern)?;
    let flat_branches = flatten_tokens(&raw_tokens, pattern)?;
    let branches = flat_branches
        .into_iter()
        .map(|tokens| classify_branch(prefix, tokens))
        .collect();
    let descriptor = RoutePatternDescriptor::Pattern {
        prefix: prefix.to_owned(),
        pattern: pattern.to_owned(),
        full_pattern: format!("{prefix}{pattern}"),
    };
    Ok(CompiledRoute {
        pattern: descriptor,
        branches,
    })
}

fn parse_pattern(pattern: &str) -> Result<Vec<RawToken>, ServerError> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut idx = 0;
    parse_tokens(&chars, &mut idx, 0)
}

fn parse_tokens(
    chars: &[char],
    idx: &mut usize,
    depth: usize,
) -> Result<Vec<RawToken>, ServerError> {
    let mut out = Vec::new();
    let mut literal = String::new();

    while *idx < chars.len() {
        match chars[*idx] {
            '}' => {
                if depth == 0 {
                    return Err(ServerError::internal("unexpected `}` in route pattern"));
                }
                flush_raw_text(&mut literal, &mut out);
                *idx += 1;
                return Ok(out);
            }
            '{' => {
                if depth >= MAX_GROUP_DEPTH {
                    return Err(ServerError::internal(
                        "optional group nesting too deep in route pattern",
                    ));
                }
                flush_raw_text(&mut literal, &mut out);
                *idx += 1;
                let inner = parse_tokens(chars, idx, depth + 1)?;
                if !inner.is_empty() {
                    out.push(RawToken::Group(inner));
                }
            }
            ':' => {
                flush_raw_text(&mut literal, &mut out);
                *idx += 1;
                let name = parse_param_name(chars, idx)?;
                out.push(RawToken::Param(name));
            }
            '*' => {
                flush_raw_text(&mut literal, &mut out);
                *idx += 1;
                let name = parse_param_name(chars, idx)?;
                out.push(RawToken::Wildcard(name));
            }
            '\\' => {
                *idx += 1;
                if *idx >= chars.len() {
                    return Err(ServerError::internal(
                        "unexpected trailing backslash in route pattern",
                    ));
                }
                literal.push(chars[*idx]);
                *idx += 1;
            }
            ch => {
                literal.push(ch);
                *idx += 1;
            }
        }
    }

    if depth > 0 {
        return Err(ServerError::internal("unclosed `{` in route pattern"));
    }
    flush_raw_text(&mut literal, &mut out);
    Ok(out)
}

fn flush_raw_text(literal: &mut String, out: &mut Vec<RawToken>) {
    if !literal.is_empty() {
        out.push(RawToken::Text(std::mem::take(literal)));
    }
}

fn parse_param_name(chars: &[char], idx: &mut usize) -> Result<String, ServerError> {
    if *idx < chars.len() && chars[*idx] == '"' {
        *idx += 1;
        let mut name = String::new();
        while *idx < chars.len() {
            let ch = chars[*idx];
            *idx += 1;
            if ch == '\\' {
                if *idx >= chars.len() {
                    return Err(ServerError::internal("unterminated quoted parameter name"));
                }
                name.push(chars[*idx]);
                *idx += 1;
            } else if ch == '"' {
                if name.is_empty() {
                    return Err(ServerError::internal(
                        "missing parameter name in route pattern",
                    ));
                }
                return Ok(name);
            } else {
                name.push(ch);
            }
        }
        return Err(ServerError::internal("unterminated quoted parameter name"));
    }

    let mut name = String::new();
    while *idx < chars.len() {
        let ch = chars[*idx];
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '$' {
            name.push(ch);
            *idx += 1;
        } else {
            break;
        }
    }
    if name.is_empty() {
        return Err(ServerError::internal(
            "missing parameter name in route pattern",
        ));
    }
    Ok(name)
}

fn flatten_tokens(
    tokens: &[RawToken],
    original_pattern: &str,
) -> Result<Vec<Vec<FlatToken>>, ServerError> {
    let mut branches: Vec<Vec<FlatToken>> = Vec::new();
    let mut acc: Vec<FlatToken> = Vec::new();
    expand_slice(tokens, 0, &mut acc, &mut branches, original_pattern)?;
    Ok(branches)
}

fn expand_slice(
    list: &[RawToken],
    mut idx: usize,
    acc: &mut Vec<FlatToken>,
    branches: &mut Vec<Vec<FlatToken>>,
    original_pattern: &str,
) -> Result<(), ServerError> {
    let entry_len = acc.len();
    let entry_last_text = match acc.last() {
        Some(FlatToken::Text { lower }) => Some(lower.clone()),
        _ => None,
    };

    while idx < list.len() {
        match &list[idx] {
            RawToken::Group(group_tokens) => {
                let next_idx = idx + 1;
                let saved_len = acc.len();
                let saved_text = match acc.last() {
                    Some(FlatToken::Text { lower }) => Some(lower.clone()),
                    _ => None,
                };

                // Branch 1: include optional group (greedy priority, matching path-to-regexp).
                let mut combined = Vec::with_capacity(group_tokens.len() + list.len() - next_idx);
                combined.extend_from_slice(group_tokens);
                combined.extend_from_slice(&list[next_idx..]);
                expand_slice(&combined, 0, acc, branches, original_pattern)?;

                // Restore accumulator and take Branch 2: omit optional group.
                acc.truncate(saved_len);
                if let Some(prev) = saved_text {
                    acc[saved_len - 1] = FlatToken::Text { lower: prev };
                }
                idx = next_idx;
            }
            RawToken::Text(text) => {
                let lower = text.to_ascii_lowercase();
                if let Some(FlatToken::Text { lower: existing }) = acc.last_mut() {
                    existing.push_str(&lower);
                } else {
                    acc.push(FlatToken::Text { lower });
                }
                idx += 1;
            }
            RawToken::Param(name) => {
                if matches!(
                    acc.last(),
                    Some(FlatToken::Param(_) | FlatToken::Wildcard(_))
                ) {
                    return Err(ServerError::internal(format!(
                        "missing separator text before parameter `{name}` in route pattern `{original_pattern}`"
                    )));
                }
                acc.push(FlatToken::Param(name.clone()));
                idx += 1;
            }
            RawToken::Wildcard(name) => {
                if matches!(
                    acc.last(),
                    Some(FlatToken::Param(_) | FlatToken::Wildcard(_))
                ) {
                    return Err(ServerError::internal(format!(
                        "missing separator text before wildcard `{name}` in route pattern `{original_pattern}`"
                    )));
                }
                acc.push(FlatToken::Wildcard(name.clone()));
                idx += 1;
            }
        }
    }

    if branches.len() >= MAX_COMBINATIONS {
        return Err(ServerError::internal(format!(
            "too many optional group combinations (exceeds {MAX_COMBINATIONS}) in route pattern `{original_pattern}`"
        )));
    }
    branches.push(acc.clone());

    acc.truncate(entry_len);
    if let Some(prev) = entry_last_text {
        acc[entry_len - 1] = FlatToken::Text { lower: prev };
    }
    Ok(())
}

fn classify_branch(prefix: &str, tokens: Vec<FlatToken>) -> CompiledBranch {
    let prefix_opt = (!prefix.is_empty()).then(|| prefix.to_owned());
    let prefix_lower = prefix.to_ascii_lowercase();

    // Purely static branch.
    if tokens.is_empty() {
        return CompiledBranch::Static {
            lower_path: prefix_lower,
            prefix: prefix_opt,
        };
    }
    if tokens.len() == 1
        && let FlatToken::Text { lower } = &tokens[0]
    {
        return CompiledBranch::Static {
            lower_path: format!("{prefix_lower}{lower}"),
            prefix: prefix_opt,
        };
    }

    // Build full token list with prefix prepended for radix classification.
    let full: Vec<FlatToken> = if prefix.is_empty() {
        tokens.clone()
    } else if let Some(FlatToken::Text { lower }) = tokens.first() {
        let mut v = Vec::with_capacity(tokens.len());
        v.push(FlatToken::Text {
            lower: format!("{prefix_lower}{lower}"),
        });
        v.extend_from_slice(&tokens[1..]);
        v
    } else {
        let mut v = Vec::with_capacity(tokens.len() + 1);
        v.push(FlatToken::Text {
            lower: prefix_lower,
        });
        v.extend_from_slice(&tokens);
        v
    };

    // Check if the branch fits cleanly into the segment radix trie:
    // - Must start with '/'
    // - Every param must occupy an entire segment (preceded by '/' and followed by '/' or end)
    // - Any wildcard must be the final token and immediately preceded by '/'
    if let Some(FlatToken::Text { lower: first_text }) = full.first()
        && first_text.starts_with('/')
    {
        let mut segments = Vec::new();
        let mut valid = true;

        for (i, tok) in full.iter().enumerate() {
            match tok {
                FlatToken::Text { lower: text } => {
                    let is_first = i == 0;
                    let is_last = i + 1 == full.len();
                    if !is_first && !text.starts_with('/') {
                        valid = false;
                        break;
                    }
                    if !is_last && !text.ends_with('/') {
                        valid = false;
                        break;
                    }
                    let start = 1;
                    let end = if is_last { text.len() } else { text.len() - 1 };
                    if start <= end {
                        if is_last && !is_first && start == end {
                            // Pattern ended with '/' right after a capture (e.g. `/users/:id/`).
                            segments.push(RadixSegment::Static(String::new()));
                        } else if start < end || (is_last && start == end) {
                            for part in text[start..end].split('/') {
                                segments.push(RadixSegment::Static(part.to_owned()));
                            }
                        }
                    }
                }
                FlatToken::Param(name) => {
                    segments.push(RadixSegment::Param(name.clone()));
                }
                FlatToken::Wildcard(name) => {
                    if i + 1 != full.len() {
                        valid = false;
                        break;
                    }
                    segments.push(RadixSegment::Wildcard(name.clone()));
                }
            }
        }

        if valid {
            return CompiledBranch::Radix {
                segments,
                prefix: prefix_opt,
            };
        }
    }

    CompiledBranch::Complex {
        tokens,
        prefix: prefix.to_owned(),
    }
}
