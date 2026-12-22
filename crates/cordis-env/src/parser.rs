//! Zero-regex `.env` parser with diagnostics and DoS-bounded `dotenv-expand` variable expansion.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use serde::{Deserialize, Serialize};

/// Maximum byte length of a single expanded variable value (1 MiB).
pub const MAX_EXPANDED_VALUE_BYTES: usize = 1024 * 1024;
/// Maximum recursion depth for nested fallbacks and variable reference chains.
pub const MAX_EXPANSION_DEPTH: usize = 64;
const MAX_EXPANSION_STEPS: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvParseDiagnosticKind {
    MissingSeparator,
    InvalidKey,
    UnclosedQuote,
}

impl fmt::Display for EnvParseDiagnosticKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingSeparator => "missing separator",
            Self::InvalidKey => "invalid key",
            Self::UnclosedQuote => "unclosed quote",
        })
    }
}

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedEnvEntry {
    pub key: String,
    pub value: String,
    pub line: usize,
}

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

/// Parses `.env` text into ordered entries with 1-based line numbers and syntax diagnostics.
pub fn parse_dotenv_with_diagnostics(src: &str, file: Option<&str>) -> ParsedDotenv {
    let normalized = normalize_newlines(src);
    let file_owned = file.map(str::to_string);
    let mut entries: Vec<ParsedEnvEntry> = Vec::new();
    let mut index_by_key: HashMap<String, usize> = HashMap::new();
    let mut diagnostics: Vec<EnvParseDiagnostic> = Vec::new();
    let bytes = normalized.as_bytes();
    let len = bytes.len();
    let (mut i, mut line) = (0, 1usize);

    while i < len {
        while i < len && matches!(bytes[i], b' ' | b'\t' | b'\n') {
            line += usize::from(bytes[i] == b'\n');
            i += 1;
        }
        if i >= len {
            break;
        }
        if bytes[i] == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        let entry_line = line;
        if normalized[i..].starts_with("export")
            && i + 6 < len
            && matches!(bytes[i + 6], b' ' | b'\t')
        {
            i += 6;
            while i < len && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
        }

        let key_start = i;
        while i < len && !matches!(bytes[i], b'=' | b':' | b'\n') {
            i += 1;
        }
        if i >= len || bytes[i] == b'\n' {
            diagnostics.push(EnvParseDiagnostic {
                file: file_owned.clone(),
                line: entry_line,
                kind: EnvParseDiagnosticKind::MissingSeparator,
                message: "missing '=' or ':' separator".into(),
            });
            continue;
        }

        let key = normalized[key_start..i].trim();
        i += 1;

        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        {
            diagnostics.push(EnvParseDiagnostic {
                file: file_owned.clone(),
                line: entry_line,
                kind: EnvParseDiagnosticKind::InvalidKey,
                message: if key.is_empty() {
                    "empty environment variable key".into()
                } else {
                    format!("invalid environment variable key '{key}'")
                },
            });
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        while i < len && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }

        let value = if i >= len || bytes[i] == b'\n' {
            String::new()
        } else if matches!(bytes[i], b'"' | b'\'' | b'`') {
            let quote = bytes[i];
            i += 1;
            let mut raw = String::new();
            let mut closed = false;
            while i < len {
                if quote == b'"' && bytes[i] == b'\\' && i + 1 < len {
                    raw.push('\\');
                    let next_ch = normalized[i + 1..].chars().next().unwrap();
                    line += usize::from(next_ch == '\n');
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
                line += usize::from(ch == '\n');
                raw.push(ch);
                i += ch.len_utf8();
            }
            if !closed {
                diagnostics.push(EnvParseDiagnostic {
                    file: file_owned.clone(),
                    line: entry_line,
                    kind: EnvParseDiagnosticKind::UnclosedQuote,
                    message: format!("unclosed {} quote", quote as char),
                });
            }
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            if quote == b'"' {
                unescape_double_quoted(&raw)
            } else {
                raw
            }
        } else {
            let val_start = i;
            while i < len && !matches!(bytes[i], b'\n' | b'#') {
                i += 1;
            }
            let val = normalized[val_start..i].trim().to_string();
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            val
        };

        if let Some(&idx) = index_by_key.get(key) {
            entries[idx].value = value;
            entries[idx].line = entry_line;
        } else {
            index_by_key.insert(key.to_string(), entries.len());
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

/// Parses `.env` text into declaration-ordered `(key, value)` pairs.
pub fn parse_dotenv(src: &str) -> Vec<(String, String)> {
    parse_dotenv_with_diagnostics(src, None)
        .entries
        .into_iter()
        .map(|e| (e.key, e.value))
        .collect()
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

struct ExpandCtx<'a> {
    process_env: &'a BTreeMap<String, String>,
    raw: HashMap<&'a str, &'a str>,
    memo: HashMap<&'a str, String>,
    active: HashSet<&'a str>,
    remaining_steps: usize,
}

/// Expands variable references in `parsed` against `process_env` and earlier entries.
///
/// Process environment variables (including empty string `""`) always take precedence.
/// Bounded by [`MAX_EXPANSION_DEPTH`], [`MAX_EXPANDED_VALUE_BYTES`], and a per-key step cap.
pub fn expand_env(
    parsed: &[(String, String)],
    process_env: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let raw: HashMap<&str, &str> = parsed
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let mut ctx = ExpandCtx {
        process_env,
        raw,
        memo: HashMap::with_capacity(parsed.len()),
        active: HashSet::new(),
        remaining_steps: MAX_EXPANSION_STEPS,
    };

    for (key, _) in parsed {
        let k = key.as_str();
        if process_env.get(k).is_some_and(|v| !v.is_empty()) || ctx.memo.contains_key(k) {
            continue;
        }
        let val = ctx.raw[k];
        ctx.remaining_steps = MAX_EXPANSION_STEPS;
        ctx.active.insert(k);
        let mut out = String::with_capacity(val.len().min(MAX_EXPANDED_VALUE_BYTES));
        let mut tainted = false;
        expand_into(val, &mut out, &mut ctx, &mut tainted, 0);
        ctx.active.remove(k);
        ctx.memo.insert(k, out);
    }

    let mut env = process_env.clone();
    for (k, v) in ctx.memo {
        if !process_env.contains_key(k) {
            env.insert(k.to_string(), v);
        }
    }
    env
}

fn push_capped(out: &mut String, s: &str) -> bool {
    let rem = MAX_EXPANDED_VALUE_BYTES.saturating_sub(out.len());
    if s.len() <= rem {
        out.push_str(s);
        out.len() >= MAX_EXPANDED_VALUE_BYTES
    } else {
        out.push_str(&s[..s.floor_char_boundary(rem)]);
        true
    }
}

fn find_matching_brace(bytes: &[u8], start_after_open: usize, last_close: usize) -> Option<usize> {
    if start_after_open > last_close {
        return None;
    }
    let (mut i, mut nest) = (start_after_open, 1usize);
    while i <= last_close {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            nest += 1;
            i += 2;
            continue;
        }
        if bytes[i] == b'}' {
            nest -= 1;
            if nest == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn expand_into(
    input: &str,
    out: &mut String,
    ctx: &mut ExpandCtx<'_>,
    tainted: &mut bool,
    depth: usize,
) -> bool {
    if depth >= MAX_EXPANSION_DEPTH {
        *tainted = true;
        return false;
    }
    let bytes = input.as_bytes();
    let len = bytes.len();
    let last_close = bytes.iter().rposition(|&b| b == b'}');
    let (mut i, mut lit_start) = (0, 0);

    while i < len {
        if bytes[i] == b'\\' && i + 1 < len && bytes[i + 1] == b'$' {
            if (lit_start < i && push_capped(out, &input[lit_start..i])) || push_capped(out, "$") {
                return true;
            }
            i += 2;
            lit_start = i;
            continue;
        }
        if bytes[i] != b'$' {
            i += 1;
            continue;
        }
        if i + 1 < len
            && bytes[i + 1] == b'{'
            && let Some(lc) = last_close
            && let Some(close) = find_matching_brace(bytes, i + 2, lc)
        {
            if lit_start < i && push_capped(out, &input[lit_start..i]) {
                return true;
            }
            if resolve_braced(&input[i + 2..close], out, ctx, tainted, depth) {
                return true;
            }
            i = close + 1;
            lit_start = i;
            continue;
        }
        if i + 1 < len && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_') {
            if lit_start < i && push_capped(out, &input[lit_start..i]) {
                return true;
            }
            let start = i + 1;
            let mut end = start + 1;
            while end < len && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            if let Some(val) = lookup_var(&input[start..end], ctx, tainted, depth)
                && push_capped(out, &val)
            {
                return true;
            }
            i = end;
            lit_start = i;
            continue;
        }
        i += 1;
    }

    lit_start < len && push_capped(out, &input[lit_start..len])
}

fn resolve_braced(
    expr: &str,
    out: &mut String,
    ctx: &mut ExpandCtx<'_>,
    tainted: &mut bool,
    depth: usize,
) -> bool {
    let bytes = expr.as_bytes();
    let op = bytes.iter().enumerate().find_map(|(idx, &b)| match b {
        b':' if bytes.get(idx + 1) == Some(&b'-') => Some((idx, ":-")),
        b':' if bytes.get(idx + 1) == Some(&b'+') => Some((idx, ":+")),
        b'-' => Some((idx, "-")),
        b'+' => Some((idx, "+")),
        _ => None,
    });

    if let Some((pos, op)) = op {
        let fallback = &expr[pos + op.len()..];
        let use_fallback = match lookup_var(&expr[..pos], ctx, tainted, depth) {
            Some(v) => match op {
                ":-" if !v.is_empty() => return push_capped(out, &v),
                "-" => return push_capped(out, &v),
                ":+" => !v.is_empty(),
                ":-" | "+" => true,
                _ => false,
            },
            None => matches!(op, ":-" | "-"),
        };
        use_fallback && expand_into(fallback, out, ctx, tainted, depth + 1)
    } else if let Some(val) = lookup_var(expr, ctx, tainted, depth) {
        push_capped(out, &val)
    } else {
        false
    }
}

fn lookup_var<'a>(
    name: &str,
    ctx: &mut ExpandCtx<'a>,
    tainted: &mut bool,
    depth: usize,
) -> Option<Cow<'a, str>> {
    if let Some(val) = ctx.memo.get(name) {
        return Some(Cow::Owned(val.clone()));
    }
    if ctx.active.contains(name) {
        *tainted = true;
        return Some(Cow::Borrowed(""));
    }
    if let Some(val) = ctx.process_env.get(name) {
        return Some(Cow::Borrowed(val.as_str()));
    }
    let (&key_ref, &raw) = ctx.raw.get_key_value(name)?;
    if depth + 1 >= MAX_EXPANSION_DEPTH || ctx.remaining_steps == 0 {
        *tainted = true;
        return Some(Cow::Borrowed(""));
    }
    ctx.remaining_steps -= 1;
    ctx.active.insert(key_ref);
    let mut out = String::with_capacity(raw.len().min(MAX_EXPANDED_VALUE_BYTES));
    let mut child_tainted = false;
    expand_into(raw, &mut out, ctx, &mut child_tainted, depth + 1);
    ctx.active.remove(key_ref);
    if child_tainted {
        *tainted = true;
    } else {
        ctx.memo.insert(key_ref, out.clone());
    }
    Some(Cow::Owned(out))
}
