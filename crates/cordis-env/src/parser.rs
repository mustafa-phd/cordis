use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::fmt;

use serde::{Deserialize, Serialize};

/// Category of a `.env` syntax diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvParseDiagnosticKind {
    /// Non-empty, non-comment line without a `=` or `:` separator.
    MissingSeparator,
    /// Empty key or key containing invalid characters.
    InvalidKey,
    /// Quoted value reached EOF without a matching closing quote.
    UnclosedQuote,
}

impl fmt::Display for EnvParseDiagnosticKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSeparator => f.write_str("missing separator"),
            Self::InvalidKey => f.write_str("invalid key"),
            Self::UnclosedQuote => f.write_str("unclosed quote"),
        }
    }
}

/// Structured diagnostic produced while parsing a `.env` source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvParseDiagnostic {
    pub file: Option<String>,
    pub line: usize,
    pub kind: EnvParseDiagnosticKind,
    pub message: String,
}

impl fmt::Display for EnvParseDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.file {
            Some(file) => write!(f, "{file}:{} ({}): {}", self.line, self.kind, self.message),
            None => write!(f, "line {} ({}): {}", self.line, self.kind, self.message),
        }
    }
}

/// Parsed `.env` key-value entry with its 1-based declaration line number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedEnvEntry {
    pub key: String,
    pub value: String,
    pub line: usize,
}

/// Full result of parsing a `.env` document, including ordered entries and diagnostics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedDotenv {
    pub entries: Vec<ParsedEnvEntry>,
    pub diagnostics: Vec<EnvParseDiagnostic>,
}

fn normalize_newlines(src: &str) -> Cow<'_, str> {
    if !src.as_bytes().contains(&b'\r') {
        return Cow::Borrowed(src);
    }
    let mut out = String::with_capacity(src.len());
    let mut chars = src.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push('\n');
        } else {
            out.push(ch);
        }
    }
    Cow::Owned(out)
}

/// Parses `.env` formatted text into ordered entries with 1-based line numbers
/// and collects structured syntax diagnostics.
pub fn parse_dotenv_with_diagnostics(src: &str, file: Option<&str>) -> ParsedDotenv {
    let normalized = normalize_newlines(src);
    let file_owned = file.map(str::to_string);
    let mut entries: Vec<ParsedEnvEntry> = Vec::new();
    let mut index_by_key: HashMap<String, usize> = HashMap::new();
    let mut diagnostics: Vec<EnvParseDiagnostic> = Vec::new();
    let bytes = normalized.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut line = 1usize;

    while i < len {
        // Skip leading whitespace and blank lines.
        while i < len && matches!(bytes[i], b' ' | b'\t' | b'\n') {
            if bytes[i] == b'\n' {
                line += 1;
            }
            i += 1;
        }
        if i >= len {
            break;
        }

        // Skip comment lines.
        if bytes[i] == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        let entry_line = line;

        // Optional `export ` prefix.
        if normalized[i..].starts_with("export")
            && i + 6 < len
            && matches!(bytes[i + 6], b' ' | b'\t')
        {
            i += 6;
            while i < len && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
        }

        // Parse key up to `=` or `:` or newline.
        let key_start = i;
        while i < len && !matches!(bytes[i], b'=' | b':' | b'\n') {
            i += 1;
        }
        if i >= len || bytes[i] == b'\n' {
            diagnostics.push(EnvParseDiagnostic {
                file: file_owned.clone(),
                line: entry_line,
                kind: EnvParseDiagnosticKind::MissingSeparator,
                message: "missing '=' or ':' separator".to_string(),
            });
            continue;
        }

        let key = normalized[key_start..i].trim();
        // Advance past `=` or `:`.
        i += 1;

        if key.is_empty() || !is_valid_key(key) {
            diagnostics.push(EnvParseDiagnostic {
                file: file_owned.clone(),
                line: entry_line,
                kind: EnvParseDiagnosticKind::InvalidKey,
                message: if key.is_empty() {
                    "empty environment variable key".to_string()
                } else {
                    format!("invalid environment variable key '{key}'")
                },
            });
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Skip horizontal whitespace after separator.
        while i < len && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }

        let value = if i >= len || bytes[i] == b'\n' {
            String::new()
        } else if matches!(bytes[i], b'"' | b'\'' | b'`') {
            let quote = bytes[i];
            let quote_char = quote as char;
            i += 1;
            let mut raw = String::new();
            let mut closed = false;
            while i < len {
                if quote == b'"' && bytes[i] == b'\\' && i + 1 < len {
                    raw.push('\\');
                    let next_ch = normalized[i + 1..].chars().next().unwrap();
                    if next_ch == '\n' {
                        line += 1;
                    }
                    raw.push(next_ch);
                    i += 1 + next_ch.len_utf8();
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    closed = true;
                    break;
                }
                let ch = normalized[i..].chars().next().unwrap();
                if ch == '\n' {
                    line += 1;
                }
                raw.push(ch);
                i += ch.len_utf8();
            }
            if !closed {
                diagnostics.push(EnvParseDiagnostic {
                    file: file_owned.clone(),
                    line: entry_line,
                    kind: EnvParseDiagnosticKind::UnclosedQuote,
                    message: format!("unclosed {quote_char} quote"),
                });
            }
            // Skip remainder of line after closing quote.
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            if quote == b'"' {
                unescape_double_quoted(&raw)
            } else {
                raw
            }
        } else {
            // Unquoted value: ends at `#` or newline, trimmed.
            let val_start = i;
            while i < len && bytes[i] != b'\n' {
                if bytes[i] == b'#' {
                    break;
                }
                i += 1;
            }
            let val = normalized[val_start..i].trim().to_string();
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            val
        };

        // Update existing key in-place in O(1) or append, preserving declaration order.
        if let Some(&idx) = index_by_key.get(key) {
            entries[idx].value = value;
            entries[idx].line = entry_line;
        } else {
            let idx = entries.len();
            index_by_key.insert(key.to_string(), idx);
            entries.push(ParsedEnvEntry {
                key: key.to_string(),
                value,
                line: entry_line,
            });
        }
    }

    ParsedDotenv {
        entries,
        diagnostics,
    }
}

/// Parses `.env` formatted text into key-value pairs, matching `dotenv` semantics.
///
/// Preserves declaration order in the returned `Vec<(String, String)>` so that
/// subsequent expansion can resolve earlier declarations before later ones
/// regardless of alphabetical key order.
pub fn parse_dotenv(src: &str) -> Vec<(String, String)> {
    parse_dotenv_with_diagnostics(src, None)
        .entries
        .into_iter()
        .map(|entry| (entry.key, entry.value))
        .collect()
}

fn is_valid_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn unescape_double_quoted(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Maximum byte length of a single expanded variable value.
///
/// Prevents exponential concatenation chains (e.g. `V0=${V1}${V1}`) from
/// exhausting heap memory or panicking during expansion.
const MAX_EXPANDED_VALUE_BYTES: usize = 1024 * 1024;

enum ExpandState {
    Expanding,
    Expanded(String),
}

struct ExpandContext<'a> {
    process_env: &'a BTreeMap<String, String>,
    raw_map: HashMap<&'a str, &'a str>,
    memo: HashMap<&'a str, ExpandState>,
}

/// Expands variable references in `parsed` entries against `process_env` and
/// previously expanded values, matching `dotenv-expand` + `@cordisjs/env` semantics.
///
/// Variables already present in `process_env` (including empty string `""`)
/// always take precedence over `.env` file values.
pub fn expand_env(
    parsed: &[(String, String)],
    process_env: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut raw_map: HashMap<&str, &str> = HashMap::with_capacity(parsed.len());
    for (k, v) in parsed {
        raw_map.insert(k.as_str(), v.as_str());
    }

    let mut ctx = ExpandContext {
        process_env,
        raw_map,
        memo: HashMap::with_capacity(parsed.len()),
    };

    for (key, _) in parsed {
        let key_str = key.as_str();
        // If process_env has a non-empty value, dotenv-expand keeps it;
        // if process_env has an empty value, we still re-apply process_env at the end.
        if let Some(existing) = process_env.get(key_str)
            && !existing.is_empty()
        {
            continue;
        }
        if matches!(ctx.memo.get(key_str), Some(ExpandState::Expanded(_))) {
            continue;
        }
        let raw_value = ctx.raw_map[key_str];
        ctx.memo.insert(key_str, ExpandState::Expanding);
        let mut out = String::with_capacity(raw_value.len().min(MAX_EXPANDED_VALUE_BYTES));
        let mut tainted = false;
        expand_value_into(raw_value, &mut out, &mut ctx, &mut tainted);
        ctx.memo.insert(key_str, ExpandState::Expanded(out));
    }

    // Start from process_env so even empty-string process environment variables
    // take precedence over file values (mirrors packages/env/src/index.ts:L70-L75).
    let mut env = process_env.clone();
    for (key, state) in ctx.memo {
        if let ExpandState::Expanded(val) = state
            && !process_env.contains_key(key)
        {
            env.insert(key.to_string(), val);
        }
    }

    env
}

/// Appends `s` to `out` without exceeding `MAX_EXPANDED_VALUE_BYTES`,
/// truncating at a valid UTF-8 character boundary if needed.
///
/// Returns `true` if `out` has reached the cap and callers should stop scanning.
fn push_capped(out: &mut String, s: &str) -> bool {
    let remaining = MAX_EXPANDED_VALUE_BYTES.saturating_sub(out.len());
    if s.len() <= remaining {
        out.push_str(s);
        out.len() >= MAX_EXPANDED_VALUE_BYTES
    } else {
        let boundary = s.floor_char_boundary(remaining);
        out.push_str(&s[..boundary]);
        true
    }
}

fn expand_value_into(
    input: &str,
    out: &mut String,
    ctx: &mut ExpandContext<'_>,
    tainted: &mut bool,
) -> bool {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut literal_start = 0;

    while i < len {
        if bytes[i] == b'\\' && i + 1 < len && bytes[i + 1] == b'$' {
            if literal_start < i && push_capped(out, &input[literal_start..i]) {
                return true;
            }
            if push_capped(out, "$") {
                return true;
            }
            i += 2;
            literal_start = i;
            continue;
        }

        if bytes[i] != b'$' {
            i += 1;
            continue;
        }

        // Braced form: ${VAR}, ${VAR:-default}, ${VAR-default}, ${VAR:+alt}, ${VAR+alt}
        if i + 1 < len
            && bytes[i + 1] == b'{'
            && let Some(close) = find_matching_brace(bytes, i + 2)
        {
            if literal_start < i && push_capped(out, &input[literal_start..i]) {
                return true;
            }
            let expr = &input[i + 2..close];
            if resolve_braced_expr(expr, out, ctx, tainted) {
                return true;
            }
            i = close + 1;
            literal_start = i;
            continue;
        }

        // Unbraced form: $VAR
        if i + 1 < len && is_var_start(bytes[i + 1]) {
            if literal_start < i && push_capped(out, &input[literal_start..i]) {
                return true;
            }
            let start = i + 1;
            let mut end = start + 1;
            while end < len && is_var_continue(bytes[end]) {
                end += 1;
            }
            let var_name = &input[start..end];
            if let Some(val) = lookup_var(var_name, ctx, tainted)
                && push_capped(out, &val)
            {
                return true;
            }
            i = end;
            literal_start = i;
            continue;
        }

        i += 1;
    }

    if literal_start < len {
        return push_capped(out, &input[literal_start..len]);
    }

    false
}

fn find_matching_brace(bytes: &[u8], start: usize) -> Option<usize> {
    let mut depth = 1usize;
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            depth += 1;
            i += 2;
            continue;
        }
        if bytes[i] == b'}' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn resolve_braced_expr(
    expr: &str,
    out: &mut String,
    ctx: &mut ExpandContext<'_>,
    tainted: &mut bool,
) -> bool {
    // Check for operators: `:-`, `-`, `:+`, `+`
    let mut op_pos: Option<(usize, &str)> = None;
    let bytes = expr.as_bytes();
    for idx in 0..bytes.len() {
        if bytes[idx] == b':' && idx + 1 < bytes.len() {
            if bytes[idx + 1] == b'-' {
                op_pos = Some((idx, ":-"));
                break;
            } else if bytes[idx + 1] == b'+' {
                op_pos = Some((idx, ":+"));
                break;
            }
        } else if bytes[idx] == b'-' {
            op_pos = Some((idx, "-"));
            break;
        } else if bytes[idx] == b'+' {
            op_pos = Some((idx, "+"));
            break;
        }
    }

    if let Some((pos, op)) = op_pos {
        let var_name = &expr[..pos];
        let fallback_raw = &expr[pos + op.len()..];
        let use_fallback = match lookup_var(var_name, ctx, tainted) {
            Some(v) => match op {
                ":-" => {
                    if !v.is_empty() {
                        return push_capped(out, &v);
                    }
                    true
                }
                "-" => return push_capped(out, &v),
                ":+" => !v.is_empty(),
                "+" => true,
                _ => return false,
            },
            None => matches!(op, ":-" | "-"),
        };
        if use_fallback {
            expand_value_into(fallback_raw, out, ctx, tainted)
        } else {
            false
        }
    } else if let Some(val) = lookup_var(expr, ctx, tainted) {
        push_capped(out, &val)
    } else {
        false
    }
}

/// Ensures `name` is expanded in `ctx.memo` when acyclic, returning an owned
/// value only for cycle back-edges or cycle-tainted intermediate evaluations
/// that must not be cached for other entry points.
fn expand_if_needed(name: &str, ctx: &mut ExpandContext<'_>, tainted: &mut bool) -> Option<String> {
    match ctx.memo.get(name) {
        Some(ExpandState::Expanded(_)) => return None,
        Some(ExpandState::Expanding) => {
            *tainted = true;
            return Some(String::new());
        }
        None => {}
    }

    if ctx.process_env.contains_key(name) {
        return None;
    }

    let (&key_ref, &raw) = ctx.raw_map.get_key_value(name)?;
    ctx.memo.insert(key_ref, ExpandState::Expanding);
    let mut out = String::with_capacity(raw.len().min(MAX_EXPANDED_VALUE_BYTES));
    let mut child_tainted = false;
    expand_value_into(raw, &mut out, ctx, &mut child_tainted);
    if child_tainted {
        *tainted = true;
        ctx.memo.remove(key_ref);
        Some(out)
    } else {
        ctx.memo.insert(key_ref, ExpandState::Expanded(out));
        None
    }
}

fn lookup_var<'a>(
    name: &str,
    ctx: &'a mut ExpandContext<'_>,
    tainted: &mut bool,
) -> Option<Cow<'a, str>> {
    if let Some(owned) = expand_if_needed(name, ctx, tainted) {
        return Some(Cow::Owned(owned));
    }
    if let Some(ExpandState::Expanded(val)) = ctx.memo.get(name) {
        return Some(Cow::Borrowed(val.as_str()));
    }
    if let Some(val) = ctx.process_env.get(name) {
        return Some(Cow::Borrowed(val.as_str()));
    }
    None
}

fn is_var_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_var_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
        items
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn expand_env_linear_forward_chain_500_vars() {
        let mut entries = Vec::with_capacity(500);
        for i in 0..499 {
            entries.push((format!("V{i}"), format!("${{V{}}}", i + 1)));
        }
        entries.push(("V499".to_string(), "leaf-value".to_string()));

        let expanded = expand_env(&entries, &BTreeMap::new());
        assert_eq!(expanded.len(), 500);
        assert_eq!(expanded.get("V0").map(String::as_str), Some("leaf-value"));
        assert_eq!(expanded.get("V250").map(String::as_str), Some("leaf-value"));
        assert_eq!(expanded.get("V499").map(String::as_str), Some("leaf-value"));
    }

    #[test]
    fn expand_env_fallback_diamond_22_levels() {
        // Non-empty leaf.
        let mut non_empty = Vec::with_capacity(23);
        for i in 0..22 {
            non_empty.push((format!("V{i}"), format!("${{V{}:-${{V{}}}}}", i + 1, i + 1)));
        }
        non_empty.push(("V22".to_string(), "ok".to_string()));

        let expanded = expand_env(&non_empty, &BTreeMap::new());
        assert_eq!(expanded.get("V0").map(String::as_str), Some("ok"));

        // Empty leaf forces both branches of `:-` at every level (2^22 paths without memoization).
        let mut empty_leaf = Vec::with_capacity(24);
        empty_leaf.push(("ROOT".to_string(), "${V0:-resolved}".to_string()));
        for i in 0..22 {
            empty_leaf.push((format!("V{i}"), format!("${{V{}:-${{V{}}}}}", i + 1, i + 1)));
        }
        empty_leaf.push(("V22".to_string(), String::new()));

        let expanded = expand_env(&empty_leaf, &BTreeMap::new());
        assert_eq!(expanded.get("V0").map(String::as_str), Some(""));
        assert_eq!(expanded.get("ROOT").map(String::as_str), Some("resolved"));
    }

    #[test]
    fn expand_env_concatenation_bomb_is_capped_and_utf8_safe() {
        // 30-level doubling chain would produce 4 * 2^30 = 4 GiB without the cap.
        let mut entries = Vec::with_capacity(31);
        for i in 0..30 {
            entries.push((format!("V{i}"), format!("${{V{}}}${{V{}}}", i + 1, i + 1)));
        }
        entries.push(("V30".to_string(), "abcd".to_string()));

        let expanded = expand_env(&entries, &BTreeMap::new());
        let v0 = expanded.get("V0").expect("V0 should exist");
        assert_eq!(v0.len(), MAX_EXPANDED_VALUE_BYTES);
        assert!(v0.starts_with("abcdabcd"));

        // Multi-byte UTF-8 seed (7 bytes: 4 + 2 + 1) ensures truncation stays on a char boundary.
        let mut utf8_entries = Vec::with_capacity(21);
        for i in 0..20 {
            utf8_entries.push((format!("U{i}"), format!("${{U{}}}${{U{}}}", i + 1, i + 1)));
        }
        utf8_entries.push(("U20".to_string(), "🦀éa".to_string()));

        let expanded_utf8 = expand_env(&utf8_entries, &BTreeMap::new());
        let u0 = expanded_utf8.get("U0").expect("U0 should exist");
        assert!(u0.len() <= MAX_EXPANDED_VALUE_BYTES);
        assert!(u0.len() >= MAX_EXPANDED_VALUE_BYTES - 3);
        assert!(u0.starts_with("🦀éa🦀éa"));
    }

    #[test]
    fn expand_env_cyclic_references_and_cycle_tainting() {
        // Self-cycle.
        let self_cycle = expand_env(&pairs(&[("SELF", "s:${SELF}")]), &BTreeMap::new());
        assert_eq!(self_cycle.get("SELF").map(String::as_str), Some("s:"));

        // Direct 2-node cycle: B must not cache its cycle-tainted value "b:" from A's DFS.
        let two_cycle = expand_env(
            &pairs(&[("A", "a:${B}"), ("B", "b:${A}")]),
            &BTreeMap::new(),
        );
        assert_eq!(two_cycle.get("A").map(String::as_str), Some("a:b:"));
        assert_eq!(two_cycle.get("B").map(String::as_str), Some("b:a:b:"));

        // Tail leading into a cycle.
        let tail_cycle = expand_env(
            &pairs(&[("X", "x:${A}"), ("A", "a:${B}"), ("B", "b:${A}")]),
            &BTreeMap::new(),
        );
        assert_eq!(tail_cycle.get("X").map(String::as_str), Some("x:a:b:"));
        assert_eq!(tail_cycle.get("A").map(String::as_str), Some("a:b:"));
        assert_eq!(tail_cycle.get("B").map(String::as_str), Some("b:a:b:"));

        // Entry point referencing both nodes of a cycle in one expression.
        let multi_entry = expand_env(
            &pairs(&[("C", "${A}|${B}"), ("A", "a:${B}"), ("B", "b:${A}")]),
            &BTreeMap::new(),
        );
        assert_eq!(multi_entry.get("C").map(String::as_str), Some("a:b:|b:a:"));
        assert_eq!(multi_entry.get("A").map(String::as_str), Some("a:b:"));
        assert_eq!(multi_entry.get("B").map(String::as_str), Some("b:a:b:"));
    }

    #[test]
    fn expand_env_escaped_dollar_and_utf8_literals() {
        let entries = pairs(&[
            ("FOO", "bar"),
            ("ESC_VAR", r"\$FOO"),
            ("ESC_BRACED", r"\${FOO}"),
            ("MIXED", r"pre_\$FOO_${FOO}_$FOO-post"),
            ("ESC_IN_FALLBACK", r"${UNSET:-\$literal}"),
            ("LITERAL_DOLLAR", "cost=$1 end=$ unclosed=${FOO"),
            ("UTF8", "héllo_${FOO}_🦀_$FOO"),
        ]);

        let expanded = expand_env(&entries, &BTreeMap::new());
        assert_eq!(expanded.get("ESC_VAR").map(String::as_str), Some("$FOO"));
        assert_eq!(
            expanded.get("ESC_BRACED").map(String::as_str),
            Some("${FOO}")
        );
        assert_eq!(
            expanded.get("MIXED").map(String::as_str),
            Some("pre_$FOO_bar_bar-post")
        );
        assert_eq!(
            expanded.get("ESC_IN_FALLBACK").map(String::as_str),
            Some("$literal")
        );
        assert_eq!(
            expanded.get("LITERAL_DOLLAR").map(String::as_str),
            Some("cost=$1 end=$ unclosed=${FOO")
        );
        assert_eq!(
            expanded.get("UTF8").map(String::as_str),
            Some("héllo_bar_🦀_bar")
        );
    }

    #[test]
    fn expand_env_braced_operators_all_four() {
        let entries = pairs(&[
            ("SET", "val"),
            ("EMPTY", ""),
            // `:-` default when unset or empty
            ("COLON_DASH_SET", "${SET:-def}"),
            ("COLON_DASH_EMPTY", "${EMPTY:-def}"),
            ("COLON_DASH_UNSET", "${UNSET:-def}"),
            // `-` default only when unset
            ("DASH_SET", "${SET-def}"),
            ("DASH_EMPTY", "${EMPTY-def}"),
            ("DASH_UNSET", "${UNSET-def}"),
            // `:+` alternate when set and non-empty
            ("COLON_PLUS_SET", "${SET:+alt}"),
            ("COLON_PLUS_EMPTY", "${EMPTY:+alt}"),
            ("COLON_PLUS_UNSET", "${UNSET:+alt}"),
            // `+` alternate when set (even if empty)
            ("PLUS_SET", "${SET+alt}"),
            ("PLUS_EMPTY", "${EMPTY+alt}"),
            ("PLUS_UNSET", "${UNSET+alt}"),
            // Nested fallback
            ("NESTED", "${UNSET:-${EMPTY:-nested_default}}"),
        ]);

        let expanded = expand_env(&entries, &BTreeMap::new());
        assert_eq!(
            expanded.get("COLON_DASH_SET").map(String::as_str),
            Some("val")
        );
        assert_eq!(
            expanded.get("COLON_DASH_EMPTY").map(String::as_str),
            Some("def")
        );
        assert_eq!(
            expanded.get("COLON_DASH_UNSET").map(String::as_str),
            Some("def")
        );
        assert_eq!(expanded.get("DASH_SET").map(String::as_str), Some("val"));
        assert_eq!(expanded.get("DASH_EMPTY").map(String::as_str), Some(""));
        assert_eq!(expanded.get("DASH_UNSET").map(String::as_str), Some("def"));
        assert_eq!(
            expanded.get("COLON_PLUS_SET").map(String::as_str),
            Some("alt")
        );
        assert_eq!(
            expanded.get("COLON_PLUS_EMPTY").map(String::as_str),
            Some("")
        );
        assert_eq!(
            expanded.get("COLON_PLUS_UNSET").map(String::as_str),
            Some("")
        );
        assert_eq!(expanded.get("PLUS_SET").map(String::as_str), Some("alt"));
        assert_eq!(expanded.get("PLUS_EMPTY").map(String::as_str), Some("alt"));
        assert_eq!(expanded.get("PLUS_UNSET").map(String::as_str), Some(""));
        assert_eq!(
            expanded.get("NESTED").map(String::as_str),
            Some("nested_default")
        );
    }

    #[test]
    fn expand_env_process_env_precedence_empty_and_non_empty() {
        let mut process_env = BTreeMap::new();
        process_env.insert("P_NONEMPTY".to_string(), "from_proc".to_string());
        process_env.insert("P_EMPTY".to_string(), String::new());
        process_env.insert("ONLY_PROC_EMPTY".to_string(), String::new());

        let entries = pairs(&[
            ("REF_NONEMPTY_BEFORE", "${P_NONEMPTY}"),
            ("REF_EMPTY_BEFORE", "${P_EMPTY:-fallback}"),
            ("P_NONEMPTY", "from_file"),
            ("P_EMPTY", "from_file"),
            ("REF_NONEMPTY_AFTER", "${P_NONEMPTY}"),
            ("REF_EMPTY_AFTER", "${P_EMPTY:-fallback}"),
            ("PROC_EMPTY_COLON_DASH", "${ONLY_PROC_EMPTY:-def}"),
            ("PROC_EMPTY_DASH", "${ONLY_PROC_EMPTY-def}"),
            ("PROC_EMPTY_COLON_PLUS", "${ONLY_PROC_EMPTY:+alt}"),
            ("PROC_EMPTY_PLUS", "${ONLY_PROC_EMPTY+alt}"),
        ]);

        let expanded = expand_env(&entries, &process_env);
        assert_eq!(
            expanded.get("P_NONEMPTY").map(String::as_str),
            Some("from_proc")
        );
        assert_eq!(expanded.get("P_EMPTY").map(String::as_str), Some(""));
        assert_eq!(
            expanded.get("REF_NONEMPTY_BEFORE").map(String::as_str),
            Some("from_proc")
        );
        assert_eq!(
            expanded.get("REF_NONEMPTY_AFTER").map(String::as_str),
            Some("from_proc")
        );
        assert_eq!(
            expanded.get("REF_EMPTY_BEFORE").map(String::as_str),
            Some("fallback")
        );
        assert_eq!(
            expanded.get("REF_EMPTY_AFTER").map(String::as_str),
            Some("from_file")
        );
        assert_eq!(
            expanded.get("PROC_EMPTY_COLON_DASH").map(String::as_str),
            Some("def")
        );
        assert_eq!(
            expanded.get("PROC_EMPTY_DASH").map(String::as_str),
            Some("")
        );
        assert_eq!(
            expanded.get("PROC_EMPTY_COLON_PLUS").map(String::as_str),
            Some("")
        );
        assert_eq!(
            expanded.get("PROC_EMPTY_PLUS").map(String::as_str),
            Some("alt")
        );
    }
}
