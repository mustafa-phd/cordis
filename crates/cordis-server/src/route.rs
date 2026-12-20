//! Route pattern compilation and matching matching `packages/server/core/src/route.ts`.
//!
//! Supports:
//! - `StringRoutePattern` (`path-to-regexp` v8 semantics: `:param`, `:"param"`, `*wildcard`,
//!   `{...}` optional groups, prefix stripping, and `decodeURIComponent` parameter decoding)
//! - `RegExpRoutePattern` (raw regular expression matching with positional captures)
//! - `is_encoded` path validation matching JavaScript `decodeURI`

use std::collections::BTreeMap;

use regex::Regex;

use crate::error::ServerError;
use crate::protocol::RoutePatternDescriptor;

/// Extracted route parameters from a matched HTTP or WebSocket route.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteParams {
    /// Named parameters (for string route patterns) or stringified capture indices (for regex routes).
    pub named: BTreeMap<String, String>,
    /// Positional capture groups (`[0]` = full match, `[1..]` = capture groups) for regex routes.
    pub positional: Vec<Option<String>>,
}

impl RouteParams {
    /// Looks up a named parameter (or stringified positional index such as `"1"`).
    pub fn get(&self, name: &str) -> Option<&str> {
        self.named.get(name).map(String::as_str)
    }

    /// Looks up a positional capture group (`0` is the full match, `1` is the first group).
    pub fn positional(&self, index: usize) -> Option<&str> {
        self.positional.get(index).and_then(|v| v.as_deref())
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
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Compiled route matcher separating portable string patterns from raw regex routes.
#[derive(Debug, Clone)]
pub struct CompiledRoute {
    pattern: RoutePatternDescriptor,
    matcher: RouteMatcher,
}

#[derive(Debug, Clone)]
enum RouteMatcher {
    String {
        prefix: String,
        regex: Regex,
        keys: Vec<String>,
    },
    RegExp {
        prefix: String,
        regex: Regex,
    },
}

/// Route path specification accepted by route registration methods.
#[derive(Debug, Clone)]
pub enum RoutePath {
    /// Portable `path-to-regexp` string pattern (e.g. `"/users/:id"`, `"{/*path}"`).
    String(String),
    /// Raw regular expression pattern (e.g. `r"^/re/(\d+)$"`).
    RegExp { source: String, flags: String },
}

impl RoutePath {
    /// Creates a regex route path from a regular expression pattern string.
    pub fn regex(source: impl Into<String>) -> Self {
        Self::RegExp {
            source: source.into(),
            flags: String::new(),
        }
    }

    /// Creates a regex route path with explicit flags (e.g. `"i"`).
    pub fn regex_with_flags(source: impl Into<String>, flags: impl Into<String>) -> Self {
        Self::RegExp {
            source: source.into(),
            flags: flags.into(),
        }
    }

    /// Returns the raw string pattern if this is a [`RoutePath::String`].
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            Self::RegExp { .. } => None,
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

impl CompiledRoute {
    /// Compiles a string or regex route path with an optional intercept prefix.
    pub fn compile(path: &RoutePath, prefix: &str) -> Result<Self, ServerError> {
        match path {
            RoutePath::String(pattern) => compile_string_route(prefix, pattern),
            RoutePath::RegExp { source, flags } => compile_regex_route(prefix, source, flags),
        }
    }

    /// Returns the serializable [`RoutePatternDescriptor`] for this route.
    pub fn pattern(&self) -> &RoutePatternDescriptor {
        &self.pattern
    }

    /// Matches `pathname` against this route's prefix and pattern, decoding
    /// string route parameters with `decodeURIComponent`.
    pub fn match_path(&self, pathname: &str) -> Option<RouteParams> {
        match &self.matcher {
            RouteMatcher::String {
                prefix,
                regex,
                keys,
            } => {
                let target = strip_prefix(pathname, prefix)?;
                let captures = regex.captures(target)?;
                let mut named = BTreeMap::new();
                for (index, key) in keys.iter().enumerate() {
                    if let Some(m) = captures.get(index + 1) {
                        let decoded = decode_uri_component(m.as_str())?;
                        named.insert(key.clone(), decoded);
                    }
                }
                Some(RouteParams {
                    named,
                    positional: Vec::new(),
                })
            }
            RouteMatcher::RegExp { prefix, regex } => {
                let target = strip_prefix(pathname, prefix)?;
                let captures = regex.captures(target)?;
                let mut named = BTreeMap::new();
                let mut positional = Vec::with_capacity(captures.len());
                for idx in 0..captures.len() {
                    let val = captures.get(idx).map(|m| m.as_str().to_owned());
                    if let Some(ref s) = val {
                        named.insert(idx.to_string(), s.clone());
                    }
                    positional.push(val);
                }
                Some(RouteParams { named, positional })
            }
        }
    }
}

fn strip_prefix<'a>(pathname: &'a str, prefix: &str) -> Option<&'a str> {
    if prefix.is_empty() {
        Some(pathname)
    } else {
        pathname.strip_prefix(prefix)
    }
}

fn compile_string_route(prefix: &str, pattern: &str) -> Result<CompiledRoute, ServerError> {
    let (regex_str, keys) = path_to_regexp(pattern)?;
    let regex = Regex::new(&regex_str).map_err(|err| {
        ServerError::internal(format!("invalid route pattern `{pattern}`: {err}"))
    })?;
    let descriptor = RoutePatternDescriptor::Pattern {
        prefix: prefix.to_owned(),
        pattern: pattern.to_owned(),
        full_pattern: format!("{prefix}{pattern}"),
    };
    Ok(CompiledRoute {
        pattern: descriptor,
        matcher: RouteMatcher::String {
            prefix: prefix.to_owned(),
            regex,
            keys,
        },
    })
}

fn compile_regex_route(
    prefix: &str,
    source: &str,
    flags: &str,
) -> Result<CompiledRoute, ServerError> {
    let effective_source = if flags.contains('i') {
        format!("(?i){source}")
    } else {
        source.to_owned()
    };
    let regex = Regex::new(&effective_source)
        .map_err(|err| ServerError::internal(format!("invalid regex route `{source}`: {err}")))?;
    let descriptor = RoutePatternDescriptor::RegExp {
        prefix: prefix.to_owned(),
        source: source.to_owned(),
        flags: flags.to_owned(),
    };
    Ok(CompiledRoute {
        pattern: descriptor,
        matcher: RouteMatcher::RegExp {
            prefix: prefix.to_owned(),
            regex,
        },
    })
}

/// Compiles a `path-to-regexp` v8 pattern into an anchored regular expression and key list.
///
/// Supports:
/// - Literal text and backslash escapes (`\\x`)
/// - Named parameters `:name` and quoted names `:"name"` -> `([^/]+)`
/// - Wildcard parameters `*name` and `*"name"` -> `(.+)`
/// - Optional groups `{...}` -> `(?:...)?`
/// - Trailing slash optionality matching `path-to-regexp` defaults (`trailing: true`)
fn path_to_regexp(pattern: &str) -> Result<(String, Vec<String>), ServerError> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut keys = Vec::new();
    let mut out = String::from("^");
    let mut idx = 0;

    compile_tokens(&chars, &mut idx, false, &mut out, &mut keys)?;

    // Match path-to-regexp default `trailing: true` (optional trailing `/` unless pattern already ends with optional group or wildcard).
    if !out.ends_with("/?") && !out.ends_with(")?") {
        out.push_str("/?");
    }
    out.push('$');
    Ok((out, keys))
}

fn compile_tokens(
    chars: &[char],
    idx: &mut usize,
    in_group: bool,
    out: &mut String,
    keys: &mut Vec<String>,
) -> Result<(), ServerError> {
    while *idx < chars.len() {
        match chars[*idx] {
            '}' if in_group => {
                *idx += 1;
                return Ok(());
            }
            '{' => {
                *idx += 1;
                out.push_str("(?:");
                compile_tokens(chars, idx, true, out, keys)?;
                out.push_str(")?");
            }
            ':' => {
                *idx += 1;
                let name = parse_param_name(chars, idx)?;
                keys.push(name);
                out.push_str("([^/]+)");
            }
            '*' => {
                *idx += 1;
                let name = parse_param_name(chars, idx)?;
                keys.push(name);
                out.push_str("(.+)");
            }
            '\\' => {
                *idx += 1;
                if *idx < chars.len() {
                    push_regex_escaped(out, chars[*idx]);
                    *idx += 1;
                }
            }
            ch => {
                push_regex_escaped(out, ch);
                *idx += 1;
            }
        }
    }
    if in_group {
        return Err(ServerError::internal("unclosed `{` in route pattern"));
    }
    Ok(())
}

fn parse_param_name(chars: &[char], idx: &mut usize) -> Result<String, ServerError> {
    if *idx < chars.len() && chars[*idx] == '"' {
        *idx += 1;
        let mut name = String::new();
        while *idx < chars.len() {
            let ch = chars[*idx];
            *idx += 1;
            if ch == '\\' && *idx < chars.len() {
                name.push(chars[*idx]);
                *idx += 1;
            } else if ch == '"' {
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

fn push_regex_escaped(out: &mut String, ch: char) {
    if matches!(
        ch,
        '.' | '+' | '*' | '?' | '^' | '$' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '\\'
    ) {
        out.push('\\');
    }
    out.push(ch);
}
