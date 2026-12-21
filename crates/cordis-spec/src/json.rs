//! Zero-dependency pretty-printed JSON formatter for [`ConfigValue`].
//!
//! Preserves [`ConfigValue::Object`] key insertion order and encodes Cordis
//! extension variants (`JsExpr`, `RawValue`, `Opaque`) consistently with
//! `cordis-include`.

use std::fmt::Write as _;

use crate::value::ConfigValue;

/// Pretty-prints a [`ConfigValue`] as JSON with two-space indentation while
/// preserving [`ConfigValue::Object`] key order.
pub fn dump_json(value: &ConfigValue) -> String {
    let mut out = String::new();
    write_value(value, 0, &mut out);
    out
}

/// Pretty-prints a slice of [`ConfigValue`] items as a JSON array with two-space
/// indentation without cloning into a temporary [`ConfigValue::Array`].
///
/// Produces byte-for-byte identical output to `dump_json(&ConfigValue::Array(items.to_vec()))`.
pub fn dump_json_array(items: &[ConfigValue]) -> String {
    let mut out = String::with_capacity(items.len().saturating_mul(64));
    write_array(items, 0, &mut out);
    out
}

fn write_indent(out: &mut String, depth: usize) {
    for _ in 0..depth {
        out.push_str("  ");
    }
}

fn write_escaped_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_float(f: f64, out: &mut String) {
    if !f.is_finite() {
        out.push_str("null");
        return;
    }
    if f == 0.0 {
        if f.is_sign_negative() {
            out.push_str("-0.0");
        } else {
            out.push_str("0.0");
        }
        return;
    }
    let s = f.to_string();
    out.push_str(&s);
    if !s.contains('.') && !s.contains('e') && !s.contains('E') {
        out.push_str(".0");
    }
}

fn write_array(items: &[ConfigValue], depth: usize, out: &mut String) {
    if items.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for (idx, item) in items.iter().enumerate() {
        write_indent(out, depth + 1);
        write_value(item, depth + 1, out);
        if idx + 1 < items.len() {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, depth);
    out.push(']');
}

fn write_value(value: &ConfigValue, depth: usize, out: &mut String) {
    match value {
        ConfigValue::Null => out.push_str("null"),
        ConfigValue::Bool(true) => out.push_str("true"),
        ConfigValue::Bool(false) => out.push_str("false"),
        ConfigValue::Int(i) => {
            let _ = write!(out, "{i}");
        }
        ConfigValue::Float(f) => write_float(*f, out),
        ConfigValue::String(s) => write_escaped_string(s, out),
        ConfigValue::Array(items) => write_array(items, depth, out),
        ConfigValue::Object(entries) => {
            if entries.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            for (idx, (key, val)) in entries.iter().enumerate() {
                write_indent(out, depth + 1);
                write_escaped_string(key, out);
                out.push_str(": ");
                write_value(val, depth + 1, out);
                if idx + 1 < entries.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            write_indent(out, depth);
            out.push('}');
        }
        ConfigValue::JsExpr(expr) => {
            out.push_str("{\n");
            write_indent(out, depth + 1);
            out.push_str("\"__jsExpr\": ");
            write_escaped_string(expr, out);
            out.push('\n');
            write_indent(out, depth);
            out.push('}');
        }
        ConfigValue::RawValue(inner) => {
            out.push_str("{\n");
            write_indent(out, depth + 1);
            out.push_str("\"__rawValue\": ");
            write_value(inner, depth + 1, out);
            out.push('\n');
            write_indent(out, depth);
            out.push('}');
        }
        ConfigValue::Opaque(id) => {
            let _ = write!(out, "{id}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_object_key_order_with_two_space_indent() {
        let value = ConfigValue::object(vec![
            ("zebra".into(), ConfigValue::Int(1)),
            ("alpha".into(), ConfigValue::Bool(true)),
            (
                "middle".into(),
                ConfigValue::object(vec![
                    ("second".into(), ConfigValue::String("two".into())),
                    ("first".into(), ConfigValue::Null),
                ]),
            ),
        ]);

        let expected = "\
{
  \"zebra\": 1,
  \"alpha\": true,
  \"middle\": {
    \"second\": \"two\",
    \"first\": null
  }
}";
        assert_eq!(dump_json(&value), expected);
    }

    #[test]
    fn formats_extension_variants_and_special_scalars() {
        let value = ConfigValue::Array(vec![
            ConfigValue::JsExpr("1 + 2".into()),
            ConfigValue::RawValue(Box::new(ConfigValue::Array(vec![ConfigValue::Int(42)]))),
            ConfigValue::Opaque(99),
            ConfigValue::Float(2.5),
            ConfigValue::Float(3.0),
            ConfigValue::Float(f64::NAN),
            ConfigValue::Float(f64::INFINITY),
            ConfigValue::String("line1\n\t\"quoted\"\\end\x07".into()),
            ConfigValue::Array(vec![]),
            ConfigValue::object(vec![]),
        ]);

        let expected = "\
[
  {
    \"__jsExpr\": \"1 + 2\"
  },
  {
    \"__rawValue\": [
      42
    ]
  },
  99,
  2.5,
  3.0,
  null,
  null,
  \"line1\\n\\t\\\"quoted\\\"\\\\end\\u0007\",
  [],
  {}
]";
        assert_eq!(dump_json(&value), expected);
    }

    #[test]
    fn dump_json_array_is_byte_identical_to_dump_json() {
        let empty: Vec<ConfigValue> = Vec::new();
        assert_eq!(
            dump_json_array(&empty),
            dump_json(&ConfigValue::Array(empty))
        );

        let items = vec![
            ConfigValue::object(vec![
                ("id".into(), ConfigValue::String("p1".into())),
                ("zebra".into(), ConfigValue::Int(1)),
                ("alpha".into(), ConfigValue::Bool(false)),
            ]),
            ConfigValue::JsExpr("1 + 2".into()),
            ConfigValue::RawValue(Box::new(ConfigValue::Array(vec![ConfigValue::Int(42)]))),
            ConfigValue::Opaque(99),
            ConfigValue::Float(2.5),
            ConfigValue::Float(3.0),
            ConfigValue::Float(-0.0),
            ConfigValue::Float(f64::NAN),
            ConfigValue::Float(f64::INFINITY),
            ConfigValue::String("line1\n\t\"quoted\"\\end\x07".into()),
            ConfigValue::Array(vec![]),
            ConfigValue::object(vec![]),
        ];

        assert_eq!(
            dump_json_array(&items),
            dump_json(&ConfigValue::Array(items.clone()))
        );
    }
}
