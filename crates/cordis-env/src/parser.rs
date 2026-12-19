use std::collections::{BTreeMap, HashSet};

/// Parses `.env` formatted text into key-value pairs, matching `dotenv` semantics.
///
/// Preserves declaration order in the returned `Vec<(String, String)>` so that
/// subsequent expansion can resolve earlier declarations before later ones
/// regardless of alphabetical key order.
pub fn parse_dotenv(src: &str) -> Vec<(String, String)> {
    let normalized = src.replace("\r\n", "\n").replace('\r', "\n");
    let mut entries: Vec<(String, String)> = Vec::new();
    let bytes = normalized.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        // Skip leading whitespace and blank lines.
        while i < len && matches!(bytes[i], b' ' | b'\t' | b'\n') {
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

        // Optional `export ` prefix.
        let line_start = i;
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
            // Line without separator; ignore.
            if i < len {
                i += 1;
            }
            let _ = line_start;
            continue;
        }

        let key = normalized[key_start..i].trim();
        // Advance past `=` or `:`.
        i += 1;

        if key.is_empty() || !is_valid_key(key) {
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
            i += 1;
            let mut raw = String::new();
            while i < len {
                if quote == b'"' && bytes[i] == b'\\' && i + 1 < len {
                    raw.push('\\');
                    let next_ch = normalized[i + 1..].chars().next().unwrap();
                    raw.push(next_ch);
                    i += 1 + next_ch.len_utf8();
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                let ch = normalized[i..].chars().next().unwrap();
                raw.push(ch);
                i += ch.len_utf8();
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

        // Update existing key in-place or append, preserving latest position or first position.
        if let Some(existing) = entries.iter_mut().find(|(k, _)| k == key) {
            existing.1 = value;
        } else {
            entries.push((key.to_string(), value));
        }
    }

    entries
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
