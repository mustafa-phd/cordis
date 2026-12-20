//! Native zero-dependency route pattern compilation and matching for `cordis-server`.
//!
//! Supports portable `path-to-regexp` v8 semantics:
//! - Literal text and backslash escapes (`\x`)
//! - Named parameters (`:param`, `:"param"`)
//! - Wildcard parameters (`*wildcard`, `*"wildcard"`)
//! - Nested optional groups (`{...}`)
//! - Optional trailing slashes and intercept prefix stripping
//! - `decode_uri_component` parameter decoding and `is_encoded` path validation

use std::collections::{BTreeMap, BTreeSet};

use crate::error::ServerError;
use crate::protocol::RoutePatternDescriptor;

/// Maximum nesting depth allowed for `{...}` optional groups in a route pattern.
const MAX_GROUP_DEPTH: usize = 32;

/// Maximum matcher state transitions per `match_path` call to bound backtracking.
const MAX_MATCH_STEPS: usize = 16_384;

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

/// Compiled native token matcher for portable string route patterns.
#[derive(Debug, Clone)]
pub struct CompiledRoute {
    pattern: RoutePatternDescriptor,
    matcher: RouteMatcher,
}

#[derive(Debug, Clone)]
struct RouteMatcher {
    prefix: String,
    ops: Vec<RouteOp>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RouteOp {
    Literal(String),
    Param(String),
    Wildcard(String),
    Optional { skip_to: usize },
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

impl CompiledRoute {
    /// Compiles a portable string route path with an optional intercept prefix.
    pub fn compile(path: &RoutePath, prefix: &str) -> Result<Self, ServerError> {
        match path {
            RoutePath::String(pattern) => compile_string_route(prefix, pattern),
        }
    }

    /// Returns the serializable [`RoutePatternDescriptor`] for this route.
    pub fn pattern(&self) -> &RoutePatternDescriptor {
        &self.pattern
    }

    /// Matches `pathname` against this route's prefix and compiled token sequence,
    /// decoding captured parameters with `decodeURIComponent`.
    pub fn match_path(&self, pathname: &str) -> Option<RouteParams> {
        let target = strip_prefix(pathname, &self.matcher.prefix)?;
        let ops = &self.matcher.ops;

        // Zero-allocation fast path for static routes.
        match ops.as_slice() {
            [] => return matches_end(target, 0).then(RouteParams::default),
            [RouteOp::Literal(lit)] => {
                return (target.starts_with(lit.as_str()) && matches_end(target, lit.len()))
                    .then(RouteParams::default);
            }
            _ => {}
        }

        let mut state = MatcherState {
            ops,
            target,
            captures: Vec::new(),
            failed: BTreeSet::new(),
            steps: 0,
        };
        if !state.step(0, 0) {
            return None;
        }
        let mut named = BTreeMap::new();
        for (k, v) in state.captures {
            named.insert(k.to_owned(), v);
        }
        Some(RouteParams { named })
    }
}

struct MatcherState<'a> {
    ops: &'a [RouteOp],
    target: &'a str,
    captures: Vec<(&'a str, String)>,
    failed: BTreeSet<(usize, usize)>,
    steps: usize,
}

impl<'a> MatcherState<'a> {
    fn step(&mut self, pc: usize, pos: usize) -> bool {
        if self.steps >= MAX_MATCH_STEPS {
            return false;
        }
        self.steps += 1;

        if !self.failed.is_empty() && self.failed.contains(&(pc, pos)) {
            return false;
        }

        if pc == self.ops.len() {
            return matches_end(self.target, pos);
        }

        match &self.ops[pc] {
            RouteOp::Literal(lit) => {
                if self.target[pos..].starts_with(lit.as_str())
                    && self.step(pc + 1, pos + lit.len())
                {
                    return true;
                }
            }
            RouteOp::Optional { skip_to } => {
                let saved = self.captures.len();
                if self.step(pc + 1, pos) {
                    return true;
                }
                self.captures.truncate(saved);
                if self.step(*skip_to, pos) {
                    return true;
                }
                self.captures.truncate(saved);
            }
            RouteOp::Param(name) => {
                let seg_end = pos
                    + self.target[pos..]
                        .find('/')
                        .unwrap_or(self.target.len() - pos);
                if seg_end > pos {
                    if pc + 1 == self.ops.len() {
                        if matches_end(self.target, seg_end) {
                            if let Some(decoded) = decode_uri_component(&self.target[pos..seg_end])
                            {
                                self.captures.push((name.as_str(), decoded));
                                return true;
                            }
                        }
                    } else if self.match_span(pc, pos, seg_end, name.as_str()) {
                        return true;
                    }
                }
            }
            RouteOp::Wildcard(name) => {
                if pos < self.target.len() {
                    if pc + 1 == self.ops.len() {
                        if let Some(decoded) = decode_uri_component(&self.target[pos..]) {
                            self.captures.push((name.as_str(), decoded));
                            return true;
                        }
                    } else if self.match_span(pc, pos, self.target.len(), name.as_str()) {
                        return true;
                    }
                }
            }
        }

        self.failed.insert((pc, pos));
        false
    }

    fn match_span(&mut self, pc: usize, pos: usize, max_end: usize, name: &'a str) -> bool {
        let next_lit = match self.ops.get(pc + 1) {
            Some(RouteOp::Literal(lit)) => Some(lit.as_str()),
            _ => None,
        };
        let mut end = max_end;
        while end > pos {
            let can_try = next_lit.is_none_or(|lit| self.target[end..].starts_with(lit))
                && (self.failed.is_empty() || !self.failed.contains(&(pc + 1, end)));
            if can_try {
                if let Some(decoded) = decode_uri_component(&self.target[pos..end]) {
                    let saved = self.captures.len();
                    self.captures.push((name, decoded));
                    if self.step(pc + 1, end) {
                        return true;
                    }
                    self.captures.truncate(saved);
                }
            }
            end = prev_char_boundary(self.target, end);
        }
        false
    }
}

fn matches_end(target: &str, pos: usize) -> bool {
    pos == target.len()
        || (pos + 1 == target.len()
            && target.as_bytes()[pos] == b'/'
            && (pos == 0 || target.as_bytes()[pos - 1] != b'/'))
}

fn prev_char_boundary(s: &str, mut idx: usize) -> usize {
    idx -= 1;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn strip_prefix<'a>(pathname: &'a str, prefix: &str) -> Option<&'a str> {
    if prefix.is_empty() {
        Some(pathname)
    } else {
        pathname.strip_prefix(prefix)
    }
}

fn compile_string_route(prefix: &str, pattern: &str) -> Result<CompiledRoute, ServerError> {
    let ops = parse_pattern(pattern)?;
    let descriptor = RoutePatternDescriptor::Pattern {
        prefix: prefix.to_owned(),
        pattern: pattern.to_owned(),
        full_pattern: format!("{prefix}{pattern}"),
    };
    Ok(CompiledRoute {
        pattern: descriptor,
        matcher: RouteMatcher {
            prefix: prefix.to_owned(),
            ops,
        },
    })
}

/// Parses a `path-to-regexp` v8 pattern directly into a flat sequence of [`RouteOp`] instructions.
fn parse_pattern(pattern: &str) -> Result<Vec<RouteOp>, ServerError> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut ops = Vec::new();
    let mut idx = 0;
    parse_tokens(&chars, &mut idx, 0, &mut ops)?;
    Ok(ops)
}

fn parse_tokens(
    chars: &[char],
    idx: &mut usize,
    depth: usize,
    ops: &mut Vec<RouteOp>,
) -> Result<(), ServerError> {
    let mut literal = String::new();

    while *idx < chars.len() {
        match chars[*idx] {
            '}' => {
                if depth == 0 {
                    return Err(ServerError::internal("unexpected `}` in route pattern"));
                }
                flush_literal(&mut literal, ops);
                *idx += 1;
                return Ok(());
            }
            '{' => {
                if depth >= MAX_GROUP_DEPTH {
                    return Err(ServerError::internal(
                        "optional group nesting too deep in route pattern",
                    ));
                }
                flush_literal(&mut literal, ops);
                *idx += 1;
                let opt_pos = ops.len();
                ops.push(RouteOp::Optional { skip_to: 0 });
                parse_tokens(chars, idx, depth + 1, ops)?;
                let end_pos = ops.len();
                if end_pos == opt_pos + 1 {
                    // Drop empty `{}` optional group.
                    ops.pop();
                } else {
                    ops[opt_pos] = RouteOp::Optional { skip_to: end_pos };
                }
            }
            ':' => {
                flush_literal(&mut literal, ops);
                *idx += 1;
                let name = parse_param_name(chars, idx)?;
                ops.push(RouteOp::Param(name));
            }
            '*' => {
                flush_literal(&mut literal, ops);
                *idx += 1;
                let name = parse_param_name(chars, idx)?;
                ops.push(RouteOp::Wildcard(name));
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
    flush_literal(&mut literal, ops);
    Ok(())
}

fn flush_literal(literal: &mut String, ops: &mut Vec<RouteOp>) {
    if !literal.is_empty() {
        ops.push(RouteOp::Literal(std::mem::take(literal)));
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

#[cfg(test)]
mod tests {
    use super::*;

    fn compile(pattern: &str) -> CompiledRoute {
        CompiledRoute::compile(&RoutePath::from(pattern), "").expect("valid route pattern")
    }

    fn compile_with_prefix(prefix: &str, pattern: &str) -> CompiledRoute {
        CompiledRoute::compile(&RoutePath::from(pattern), prefix).expect("valid route pattern")
    }

    #[test]
    fn static_paths_and_trailing_slashes() {
        let route = compile("/hello/world");
        assert_eq!(
            route.match_path("/hello/world"),
            Some(RouteParams::default())
        );
        assert_eq!(
            route.match_path("/hello/world/"),
            Some(RouteParams::default())
        );
        assert_eq!(route.match_path("/hello/world//"), None);
        assert_eq!(route.match_path("/hello"), None);

        let root = compile("/");
        assert_eq!(root.match_path("/"), Some(RouteParams::default()));
        assert_eq!(root.match_path("//"), None);
        assert_eq!(root.match_path(""), None);
    }

    #[test]
    fn named_and_quoted_params() {
        let route = compile("/users/:id/posts/:\"post-id\"");
        let params = route.match_path("/users/42/posts/hello%20world").unwrap();
        assert_eq!(params.get("id"), Some("42"));
        assert_eq!(params.get("post-id"), Some("hello world"));
        assert_eq!(route.match_path("/users//posts/1"), None);
        assert_eq!(route.match_path("/users/42/posts/1/extra"), None);

        // Quoted param adjacent to literal suffix
        let suffix = compile("/files/:\"name\"9.txt");
        let m = suffix.match_path("/files/report9.txt").unwrap();
        assert_eq!(m.get("name"), Some("report"));
        assert_eq!(suffix.match_path("/files/9.txt"), None);
    }

    #[test]
    fn wildcard_and_quoted_wildcard() {
        let route = compile("{/*path}");
        assert_eq!(route.match_path("/"), Some(RouteParams::default()));
        assert_eq!(
            route.match_path("/a/b/c").unwrap().get("path"),
            Some("a/b/c")
        );

        let quoted = compile("/assets/*\"file path\"");
        assert_eq!(
            quoted
                .match_path("/assets/img/logo%202.png")
                .unwrap()
                .get("file path"),
            Some("img/logo 2.png")
        );
        assert_eq!(quoted.match_path("/assets/"), None);

        let mid = compile("/v1/*dir/file.txt");
        assert_eq!(
            mid.match_path("/v1/a/b/c/file.txt").unwrap().get("dir"),
            Some("a/b/c")
        );
    }

    #[test]
    fn nested_optional_groups_and_backtracking_rollback() {
        let route = compile("/users{/:id{/:action}}");
        assert_eq!(route.match_path("/users"), Some(RouteParams::default()));
        assert_eq!(route.match_path("/users/"), Some(RouteParams::default()));

        let one = route.match_path("/users/42").unwrap();
        assert_eq!(one.get("id"), Some("42"));
        assert_eq!(one.get("action"), None);

        let two = route.match_path("/users/42/edit/").unwrap();
        assert_eq!(two.get("id"), Some("42"));
        assert_eq!(two.get("action"), Some("edit"));

        // Ensure captures from a failed optional branch are rolled back
        let rollback = compile("{/:prefix/foo}/:name");
        let matched = rollback.match_path("/baz").unwrap();
        assert_eq!(matched.get("prefix"), None);
        assert_eq!(matched.get("name"), Some("baz"));
        let matched2 = rollback.match_path("/x/foo/baz").unwrap();
        assert_eq!(matched2.get("prefix"), Some("x"));
        assert_eq!(matched2.get("name"), Some("baz"));
        assert_eq!(rollback.match_path("/x/bar/baz"), None);
    }

    #[test]
    fn escaped_characters_and_special_literals() {
        let route = compile(r"/v1.0/\:literal/\*star/\{brace\}/a+b(c)[d]?e");
        assert_eq!(
            route.match_path("/v1.0/:literal/*star/{brace}/a+b(c)[d]?e"),
            Some(RouteParams::default())
        );
        assert_eq!(
            route.match_path("/v1.0/other/*star/{brace}/a+b(c)[d]?e"),
            None
        );
    }

    #[test]
    fn prefix_stripping_and_descriptor() {
        let route = compile_with_prefix("/api", "/items/:id");
        assert_eq!(
            route.pattern(),
            &RoutePatternDescriptor::Pattern {
                prefix: "/api".to_owned(),
                pattern: "/items/:id".to_owned(),
                full_pattern: "/api/items/:id".to_owned(),
            }
        );
        assert_eq!(
            route.match_path("/api/items/99").unwrap().get("id"),
            Some("99")
        );
        assert_eq!(route.match_path("/items/99"), None);

        let bytes = route.pattern().to_postcard().unwrap();
        let decoded = RoutePatternDescriptor::from_postcard(&bytes).unwrap();
        assert_eq!(&decoded, route.pattern());
    }

    #[test]
    fn split_percent_escape_fails_and_falls_through() {
        let first = compile("/files/:\"name\"9.txt");
        let second = compile("/files/:name");

        // é is %C3%A9 -> splitting before `9.txt` yields `caf%C3%A` (invalid UTF-8)
        assert_eq!(first.match_path("/files/caf%C3%A9.txt"), None);
        assert_eq!(
            second
                .match_path("/files/caf%C3%A9.txt")
                .unwrap()
                .get("name"),
            Some("café.txt")
        );

        // Plus sign preserved literally
        assert_eq!(
            second.match_path("/files/a+b").unwrap().get("name"),
            Some("a+b")
        );
    }

    #[test]
    fn utf8_char_boundaries_do_not_panic() {
        let route = compile("/items/:name.json");
        assert_eq!(
            route.match_path("/items/日本語.json").unwrap().get("name"),
            Some("日本語")
        );
        assert_eq!(route.match_path("/items/日本語.txt"), None);
    }

    #[test]
    fn bounded_backtracking_on_pathological_patterns() {
        // 24 consecutive optional `{a}` groups followed by `b` against a non-matching input
        let pattern = format!("/{}b", "{a}".repeat(24));
        let route = compile(&pattern);
        let input = format!("/{}", "a".repeat(24));
        assert_eq!(route.match_path(&input), None);

        // Multiple wildcards against a long non-matching path
        let multi_wc = compile("/*a/*b/*c/*d/end");
        let long_path = "/x".repeat(40);
        assert_eq!(multi_wc.match_path(&long_path), None);
    }

    #[test]
    fn invalid_patterns_return_errors() {
        assert!(CompiledRoute::compile(&RoutePath::from("/users/{"), "").is_err());
        assert!(CompiledRoute::compile(&RoutePath::from("/users/}"), "").is_err());
        assert!(CompiledRoute::compile(&RoutePath::from("/users/:"), "").is_err());
        assert!(CompiledRoute::compile(&RoutePath::from("/users/*"), "").is_err());
        assert!(CompiledRoute::compile(&RoutePath::from("/users/:\"unterminated"), "").is_err());
        assert!(CompiledRoute::compile(&RoutePath::from("/users/:\"\""), "").is_err());
        assert!(CompiledRoute::compile(&RoutePath::from("/users/\\"), "").is_err());
        let deep = format!(
            "{}{}",
            "{".repeat(MAX_GROUP_DEPTH + 1),
            "}".repeat(MAX_GROUP_DEPTH + 1)
        );
        assert!(CompiledRoute::compile(&RoutePath::from(deep), "").is_err());
    }
}
