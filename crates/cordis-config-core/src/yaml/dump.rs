use crate::value::ConfigValue;

use super::parser::{is_yaml12_decimal_int, is_yaml12_float};

/// Serialize a `ConfigValue` into YAML with `!!js` and `!!raw` tags and single-quote
/// preference, matching `dumpYaml()` in `packages/include/src/yaml.ts`.
pub fn dump_yaml(value: &ConfigValue) -> String {
    let mut out = String::new();
    write_yaml_value(value, 0, &mut out);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn needs_quotes(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    if matches!(
        s,
        "null"
            | "Null"
            | "NULL"
            | "~"
            | "true"
            | "True"
            | "TRUE"
            | "false"
            | "False"
            | "FALSE"
            | ".inf"
            | ".Inf"
            | ".INF"
            | "+.inf"
            | "+.Inf"
            | "+.INF"
            | "-.inf"
            | "-.Inf"
            | "-.INF"
            | ".nan"
            | ".NaN"
            | ".NAN"
    ) {
        return true;
    }
    if is_yaml12_decimal_int(s) || is_yaml12_float(s) || s.starts_with("0x") || s.starts_with("0o")
    {
        return true;
    }
    if s.starts_with(' ') || s.ends_with(' ') || s.starts_with('\t') || s.ends_with('\t') {
        return true;
    }
    let first = s.chars().next().unwrap_or(' ');
    if matches!(
        first,
        '@' | '`'
            | '!'
            | '&'
            | '*'
            | '?'
            | ':'
            | '-'
            | '['
            | ']'
            | '{'
            | '}'
            | '#'
            | ','
            | '|'
            | '>'
            | '\''
            | '"'
            | '%'
    ) {
        return true;
    }
    s.chars()
        .any(|c| matches!(c, '\n' | '\r' | '\t' | '\0'..='\x1f') || c == '#')
        || s.contains(": ")
        || s.ends_with(':')
}

fn format_yaml_string(s: &str) -> String {
    if !needs_quotes(s) {
        return s.to_string();
    }
    let has_control = s.chars().any(|c| matches!(c, '\0'..='\x1f' | '\x7f'));
    if !has_control && !s.contains('\'') {
        return format!("'{s}'");
    }
    if !has_control && !s.contains('"') {
        return format!("\"{s}\"");
    }
    // Fall back to double-quoted escaped string.
    let mut escaped = String::with_capacity(s.len() + 2);
    escaped.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            '\0' => escaped.push_str("\\0"),
            c if (c as u32) < 0x20 => {
                escaped.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => escaped.push(c),
        }
    }
    escaped.push('"');
    escaped
}

fn format_yaml_key(key: &str) -> String {
    format_yaml_string(key)
}

fn write_indent(indent: usize, out: &mut String) {
    for _ in 0..indent {
        out.push(' ');
    }
}

fn is_inline_scalar(value: &ConfigValue) -> bool {
    match value {
        ConfigValue::Null
        | ConfigValue::Bool(_)
        | ConfigValue::Int(_)
        | ConfigValue::Float(_)
        | ConfigValue::String(_)
        | ConfigValue::JsExpr(_)
        | ConfigValue::Opaque(_) => true,
        ConfigValue::Array(items) => items.is_empty(),
        ConfigValue::Object(entries) => entries.is_empty(),
        ConfigValue::RawValue(inner) => is_inline_scalar(inner),
    }
}

fn write_yaml_value(value: &ConfigValue, indent: usize, out: &mut String) {
    match value {
        ConfigValue::Null => out.push_str("null"),
        ConfigValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        ConfigValue::Int(i) => out.push_str(&i.to_string()),
        ConfigValue::Float(f) => {
            if f.is_nan() {
                out.push_str(".nan");
            } else if f.is_infinite() {
                out.push_str(if f.is_sign_negative() {
                    "-.inf"
                } else {
                    ".inf"
                });
            } else {
                out.push_str(&f.to_string());
            }
        }
        ConfigValue::String(s) => out.push_str(&format_yaml_string(s)),
        ConfigValue::JsExpr(expr) => {
            out.push_str("!!js ");
            out.push_str(&format_yaml_string(expr));
        }
        ConfigValue::Opaque(id) => {
            out.push_str(&format!("'<opaque:{id}>'"));
        }
        ConfigValue::RawValue(inner) => match inner.as_ref() {
            ConfigValue::Array(items) if !items.is_empty() => {
                out.push_str("!!raw\n");
                write_yaml_seq(items, indent, out);
            }
            ConfigValue::Object(entries) if !entries.is_empty() => {
                out.push_str("!!raw\n");
                write_yaml_map(entries, indent, out);
            }
            other => {
                out.push_str("!!raw ");
                write_yaml_value(other, indent, out);
            }
        },
        ConfigValue::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
            } else {
                write_yaml_seq(items, indent, out);
            }
        }
        ConfigValue::Object(entries) => {
            if entries.is_empty() {
                out.push_str("{}");
            } else {
                write_yaml_map(entries, indent, out);
            }
        }
    }
}

fn write_yaml_seq(items: &[ConfigValue], indent: usize, out: &mut String) {
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        write_indent(indent, out);
        match item {
            ConfigValue::Object(entries) if !entries.is_empty() => {
                out.push_str("- ");
                write_yaml_map_after_dash(entries, indent + 2, out);
            }
            ConfigValue::Array(sub) if !sub.is_empty() => {
                out.push_str("-\n");
                write_yaml_seq(sub, indent + 2, out);
            }
            ConfigValue::RawValue(inner)
                if matches!(inner.as_ref(), ConfigValue::Array(a) if !a.is_empty())
                    || matches!(inner.as_ref(), ConfigValue::Object(o) if !o.is_empty()) =>
            {
                out.push_str("- ");
                write_yaml_value(item, indent + 2, out);
            }
            _ => {
                out.push_str("- ");
                write_yaml_value(item, indent + 2, out);
            }
        }
    }
}

fn write_yaml_map_after_dash(entries: &[(String, ConfigValue)], indent: usize, out: &mut String) {
    for (idx, (key, val)) in entries.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
            write_indent(indent, out);
        }
        write_yaml_map_entry(key, val, indent, out);
    }
}

fn write_yaml_map(entries: &[(String, ConfigValue)], indent: usize, out: &mut String) {
    for (idx, (key, val)) in entries.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        write_indent(indent, out);
        write_yaml_map_entry(key, val, indent, out);
    }
}

fn write_yaml_map_entry(key: &str, val: &ConfigValue, indent: usize, out: &mut String) {
    out.push_str(&format_yaml_key(key));
    out.push(':');
    match val {
        ConfigValue::RawValue(inner)
            if matches!(inner.as_ref(), ConfigValue::Array(a) if !a.is_empty())
                || matches!(inner.as_ref(), ConfigValue::Object(o) if !o.is_empty()) =>
        {
            out.push(' ');
            write_yaml_value(val, indent + 2, out);
        }
        _ if is_inline_scalar(val) => {
            out.push(' ');
            write_yaml_value(val, indent + 2, out);
        }
        _ => {
            out.push('\n');
            write_yaml_value(val, indent + 2, out);
        }
    }
}
