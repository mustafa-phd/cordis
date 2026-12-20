use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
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

/// Expands variable references in `parsed` entries against `process_env` and
/// previously expanded values, matching `dotenv-expand` + `@cordisjs/env` semantics.
///
/// Variables already present in `process_env` (including empty string `""`)
/// always take precedence over `.env` file values.
pub fn expand_env(
    parsed: &[(String, String)],
    process_env: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut env = process_env.clone();
    let mut parsed_map: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in parsed {
        parsed_map.insert(k.clone(), v.clone());
    }

    for (key, raw_value) in parsed {
        // If process_env has a non-empty value, dotenv-expand keeps it;
        // if process_env has an empty value, we still re-apply process_env at the end.
        if let Some(existing) = process_env.get(key) {
            if !existing.is_empty() {
                continue;
            }
        }
        let mut visiting = HashSet::new();
        visiting.insert(key.clone());
        let expanded = expand_value(raw_value, &env, &parsed_map, &mut visiting);
        env.insert(key.clone(), expanded.clone());
        parsed_map.insert(key.clone(), expanded);
    }

    // Re-apply process_env so even empty-string process environment variables
    // take precedence over file values (mirrors packages/env/src/index.ts:L70-L75).
    for (k, v) in process_env {
        env.insert(k.clone(), v.clone());
    }

    env
}

fn expand_value(
    input: &str,
    env: &BTreeMap<String, String>,
    parsed: &BTreeMap<String, String>,
    visiting: &mut HashSet<String>,
) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let len = chars.len();
    let mut i = 0;

    while i < len {
        if chars[i] == '\\' && i + 1 < len && chars[i + 1] == '$' {
            out.push('$');
            i += 2;
            continue;
        }

        if chars[i] != '$' {
            out.push(chars[i]);
            i += 1;
            continue;
        }

        // Braced form: ${VAR}, ${VAR:-default}, ${VAR-default}, ${VAR:+alt}, ${VAR+alt}
        if i + 1 < len && chars[i + 1] == '{' {
            if let Some(close) = find_matching_brace(&chars, i + 2) {
                let expr: String = chars[i + 2..close].iter().collect();
                let resolved = resolve_braced_expr(&expr, env, parsed, visiting);
                out.push_str(&resolved);
                i = close + 1;
                continue;
            }
        }

        // Unbraced form: $VAR
        if i + 1 < len && is_var_start(chars[i + 1]) {
            let start = i + 1;
            let mut end = start + 1;
            while end < len && is_var_continue(chars[end]) {
                end += 1;
            }
            let var_name: String = chars[start..end].iter().collect();
            if let Some(val) = lookup_var(&var_name, env, parsed, visiting) {
                out.push_str(&val);
            }
            i = end;
            continue;
        }

        out.push('$');
        i += 1;
    }

    out
}

fn find_matching_brace(chars: &[char], start: usize) -> Option<usize> {
    let mut depth = 1usize;
    let mut i = start;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            i += 2;
            continue;
        }
        if chars[i] == '$' && i + 1 < chars.len() && chars[i + 1] == '{' {
            depth += 1;
            i += 2;
            continue;
        }
        if chars[i] == '}' {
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
    env: &BTreeMap<String, String>,
    parsed: &BTreeMap<String, String>,
    visiting: &mut HashSet<String>,
) -> String {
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
        let val = lookup_var(var_name, env, parsed, visiting);
        match op {
            ":-" => match val {
                Some(v) if !v.is_empty() => v,
                _ => expand_value(fallback_raw, env, parsed, visiting),
            },
            "-" => match val {
                Some(v) => v,
                None => expand_value(fallback_raw, env, parsed, visiting),
            },
            ":+" => match val {
                Some(v) if !v.is_empty() => expand_value(fallback_raw, env, parsed, visiting),
                _ => String::new(),
            },
            "+" => match val {
                Some(_) => expand_value(fallback_raw, env, parsed, visiting),
                None => String::new(),
            },
            _ => String::new(),
        }
    } else {
        lookup_var(expr, env, parsed, visiting).unwrap_or_default()
    }
}

fn lookup_var(
    name: &str,
    env: &BTreeMap<String, String>,
    parsed: &BTreeMap<String, String>,
    visiting: &mut HashSet<String>,
) -> Option<String> {
    if let Some(val) = env.get(name) {
        return Some(val.clone());
    }
    if let Some(raw) = parsed.get(name) {
        if visiting.contains(name) {
            return Some(String::new());
        }
        visiting.insert(name.to_string());
        let expanded = expand_value(raw, env, parsed, visiting);
        visiting.remove(name);
        return Some(expanded);
    }
    None
}

fn is_var_start(ch: char) -> bool {
    ch.is_ascii_alphabetic() || ch == '_'
}

fn is_var_continue(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}
