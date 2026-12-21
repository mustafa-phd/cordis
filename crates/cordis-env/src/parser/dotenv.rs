use std::borrow::Cow;
use std::collections::HashMap;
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
