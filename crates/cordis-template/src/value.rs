//! Native `postcard`-serializable value representation for frontmatter and component props.

use std::collections::HashMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::codec::from_postcard_bounded;
use crate::error::TemplateError;

/// Dynamic template value shared between the frontmatter bytecode VM,
/// compiled component props, and binary `postcard` plugin envelopes.
///
/// Uses `HashMap<String, TemplateValue>` for O(1) map field lookups.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub enum TemplateValue {
    /// Null / absent value.
    #[default]
    Null,
    /// Boolean value.
    Bool(bool),
    /// 64-bit signed integer.
    Int(i64),
    /// 64-bit floating-point number.
    Float(f64),
    /// UTF-8 string.
    String(String),
    /// Ordered list of values.
    List(Vec<TemplateValue>),
    /// O(1) key-value map.
    Map(HashMap<String, TemplateValue>),
}

impl TemplateValue {
    /// Encodes this value to binary `postcard` bytes with zero JSON indirection.
    pub fn to_postcard(&self) -> Result<Vec<u8>, TemplateError> {
        postcard::to_allocvec(self).map_err(TemplateError::from)
    }

    /// Decodes a [`TemplateValue`] from binary `postcard` bytes with bounded nesting depth.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, TemplateError> {
        from_postcard_bounded(bytes)
    }

    /// Decodes a `HashMap<String, TemplateValue>` props map from binary `postcard` bytes
    /// using [`crate::DEFAULT_MAX_POSTCARD_DEPTH`] and rejecting trailing bytes.
    pub fn from_postcard_map(bytes: &[u8]) -> Result<HashMap<String, Self>, TemplateError> {
        from_postcard_bounded(bytes)
    }

    /// Returns whether this value is truthy in conditional expressions.
    #[inline]
    pub fn is_truthy(&self) -> bool {
        match self {
            Self::Null => false,
            Self::Bool(b) => *b,
            Self::Int(n) => *n != 0,
            Self::Float(f) => *f != 0.0 && !f.is_nan(),
            Self::String(s) => !s.is_empty(),
            Self::List(items) => !items.is_empty(),
            Self::Map(entries) => !entries.is_empty(),
        }
    }

    /// Converts this value into its HTML text / attribute display string.
    pub fn to_display_string(&self) -> String {
        match self {
            Self::Null => String::new(),
            Self::Bool(b) => {
                if *b {
                    "true".to_owned()
                } else {
                    "false".to_owned()
                }
            }
            Self::Int(n) => n.to_string(),
            Self::Float(f) => f.to_string(),
            Self::String(s) => s.clone(),
            Self::List(_) | Self::Map(_) => self.to_json_string(),
        }
    }

    /// Formats this value as a compact RFC 8259 JSON string in pure Rust
    /// (zero `serde_json` dependency).
    ///
    /// Note: callers embedding the result into an inline `<script>` tag MUST
    /// pass the output through [`cordis_ssr::escape_script_json`].
    pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }

    /// Appends the compact RFC 8259 JSON encoding of this value into `out`
    /// using an explicit heap stack to avoid call-stack overflow on deeply nested trees.
    pub fn write_json(&self, out: &mut String) {
        enum WriteFrame<'a> {
            List {
                iter: std::slice::Iter<'a, TemplateValue>,
                first: bool,
            },
            Map {
                iter: std::collections::hash_map::Iter<'a, String, TemplateValue>,
                first: bool,
            },
        }

        // Fast path for scalars to avoid allocating a traversal stack.
        match self {
            Self::Null | Self::Bool(_) | Self::Int(_) | Self::Float(_) | Self::String(_) => {
                write_json_scalar(self, out);
                return;
            }
            Self::List(_) | Self::Map(_) => {}
        }

        let mut stack: Vec<WriteFrame<'_>> = Vec::with_capacity(8);
        let mut current = self;

        loop {
            match current {
                Self::Null | Self::Bool(_) | Self::Int(_) | Self::Float(_) | Self::String(_) => {
                    write_json_scalar(current, out);
                }
                Self::List(items) => {
                    out.push('[');
                    stack.push(WriteFrame::List {
                        iter: items.iter(),
                        first: true,
                    });
                }
                Self::Map(entries) => {
                    out.push('{');
                    stack.push(WriteFrame::Map {
                        iter: entries.iter(),
                        first: true,
                    });
                }
            }

            loop {
                match stack.last_mut() {
                    None => return,
                    Some(WriteFrame::List { iter, first }) => {
                        if let Some(item) = iter.next() {
                            if *first {
                                *first = false;
                            } else {
                                out.push(',');
                            }
                            current = item;
                            break;
                        }
                        out.push(']');
                        stack.pop();
                    }
                    Some(WriteFrame::Map { iter, first }) => {
                        if let Some((k, v)) = iter.next() {
                            if *first {
                                *first = false;
                            } else {
                                out.push(',');
                            }
                            write_json_string(k, out);
                            out.push(':');
                            current = v;
                            break;
                        }
                        out.push('}');
                        stack.pop();
                    }
                }
            }
        }
    }

    /// Returns a human-readable type name for diagnostics.
    #[inline]
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "bool",
            Self::Int(_) => "int",
            Self::Float(_) => "float",
            Self::String(_) => "string",
            Self::List(_) => "list",
            Self::Map(_) => "map",
        }
    }

    /// Computes the deep allocation weight (node overhead, string bytes, and map key bytes)
    /// of this value using a non-recursive iterative walk, stopping early if the running total
    /// exceeds `limit`.
    ///
    /// Returns `Ok(weight)` when `weight <= limit`, or `Err(total)` as soon as `total > limit`.
    pub fn alloc_weight_bounded(&self, limit: usize) -> Result<usize, usize> {
        // O(1) zero-allocation fast path for scalar and string values.
        match self {
            Self::Null | Self::Bool(_) | Self::Int(_) | Self::Float(_) => {
                return if 1 > limit { Err(1) } else { Ok(1) };
            }
            Self::String(s) => {
                let w = s.len().max(1);
                return if w > limit { Err(w) } else { Ok(w) };
            }
            Self::List(_) | Self::Map(_) => {}
        }

        let mut total = 0usize;
        let mut stack: Vec<&Self> = Vec::with_capacity(8);
        stack.push(self);

        while let Some(node) = stack.pop() {
            match node {
                Self::Null | Self::Bool(_) | Self::Int(_) | Self::Float(_) => {
                    total = total.saturating_add(1);
                    if total > limit {
                        return Err(total);
                    }
                }
                Self::String(s) => {
                    total = total.saturating_add(s.len().max(1));
                    if total > limit {
                        return Err(total);
                    }
                }
                Self::List(items) => {
                    total = total.saturating_add(1);
                    if total > limit {
                        return Err(total);
                    }
                    for item in items {
                        stack.push(item);
                    }
                }
                Self::Map(entries) => {
                    total = total.saturating_add(1);
                    if total > limit {
                        return Err(total);
                    }
                    for (k, v) in entries {
                        total = total.saturating_add(k.len().max(1));
                        if total > limit {
                            return Err(total);
                        }
                        stack.push(v);
                    }
                }
            }
        }

        Ok(total)
    }

    /// Computes the deep allocation weight of this value using a non-recursive iterative walk,
    /// stopping early once the running total exceeds `cap`.
    ///
    /// Returns a value `<= cap` when within budget, or a value `> cap` as soon as the cap is exceeded.
    #[inline]
    pub fn alloc_weight_capped(&self, cap: usize) -> usize {
        self.alloc_weight_bounded(cap).unwrap_or_else(|over| over)
    }

    /// Estimates the deep allocation weight (number of nested elements and string/key bytes)
    /// of this value for VM allocation budget enforcement.
    pub fn alloc_weight(&self) -> usize {
        self.alloc_weight_capped(usize::MAX)
    }
}

fn write_json_scalar(val: &TemplateValue, out: &mut String) {
    match val {
        TemplateValue::Null => out.push_str("null"),
        TemplateValue::Bool(true) => out.push_str("true"),
        TemplateValue::Bool(false) => out.push_str("false"),
        TemplateValue::Int(n) => {
            use std::fmt::Write as _;
            let _ = write!(out, "{n}");
        }
        TemplateValue::Float(f) => {
            if f.is_finite() {
                use std::fmt::Write as _;
                let _ = write!(out, "{f}");
            } else {
                out.push_str("null");
            }
        }
        TemplateValue::String(s) => write_json_string(s, out),
        TemplateValue::List(_) | TemplateValue::Map(_) => {}
    }
}

fn write_json_string(s: &str, out: &mut String) {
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
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

impl fmt::Display for TemplateValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_display_string())
    }
}

impl From<bool> for TemplateValue {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

impl From<i64> for TemplateValue {
    fn from(v: i64) -> Self {
        Self::Int(v)
    }
}

impl From<i32> for TemplateValue {
    fn from(v: i32) -> Self {
        Self::Int(i64::from(v))
    }
}

impl From<f64> for TemplateValue {
    fn from(v: f64) -> Self {
        Self::Float(v)
    }
}

impl From<String> for TemplateValue {
    fn from(v: String) -> Self {
        Self::String(v)
    }
}

impl From<&str> for TemplateValue {
    fn from(v: &str) -> Self {
        Self::String(v.to_owned())
    }
}

impl From<Vec<TemplateValue>> for TemplateValue {
    fn from(v: Vec<TemplateValue>) -> Self {
        Self::List(v)
    }
}

impl From<HashMap<String, TemplateValue>> for TemplateValue {
    fn from(v: HashMap<String, TemplateValue>) -> Self {
        Self::Map(v)
    }
}
