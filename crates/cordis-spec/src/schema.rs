use std::collections::{BTreeMap, HashMap};
use std::fmt::{self, Write as _};

use serde::{Deserialize, Serialize};

use crate::value::ConfigValue;

#[doc(hidden)]
pub const MAX_SCHEMA_DEPTH: usize = 128;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SchemaType {
    Any,
    Null,
    Boolean,
    Number {
        min: Option<f64>,
        max: Option<f64>,
        integer: bool,
    },
    String {
        min_len: Option<usize>,
        max_len: Option<usize>,
        one_of: Option<Vec<std::string::String>>,
    },
    Array {
        items: Box<SchemaType>,
        max_items: Option<usize>,
    },
    Object {
        fields: BTreeMap<std::string::String, Field>,
        strict: bool,
    },
    Union {
        variants: Vec<SchemaType>,
    },
    Optional {
        inner: Box<SchemaType>,
    },
    Map {
        values: Box<SchemaType>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Field {
    pub schema: SchemaType,
    pub required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaError {
    pub path: String,
    pub message: String,
}

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}
impl std::error::Error for SchemaError {}

#[derive(Debug, Clone)]
pub struct ObjectBuilder {
    fields: BTreeMap<String, Field>,
    strict: bool,
}

impl ObjectBuilder {
    pub fn field(mut self, name: &str, schema: SchemaType, required: bool) -> Self {
        self.fields.insert(name.into(), Field { schema, required });
        self
    }
    pub fn lenient(mut self) -> Self {
        self.strict = false;
        self
    }
    pub fn build(self) -> SchemaType {
        SchemaType::Object {
            fields: self.fields,
            strict: self.strict,
        }
    }
}

pub trait Schema {
    fn schema() -> SchemaType;
}

macro_rules! impl_schemas {
    (prim: { $($t:ty => $e:expr;)* } maps: $($m:ident),*; ints: $($i:ty),*) => {
        $(impl Schema for $t { fn schema() -> SchemaType { $e } })*
        $(impl<T: Schema> Schema for $m<String, T> { fn schema() -> SchemaType { SchemaType::Map { values: Box::new(T::schema()) } } })*
        $(impl Schema for $i { fn schema() -> SchemaType { SchemaType::Number { min: Some(<$i>::MIN as f64), max: Some(<$i>::MAX as f64), integer: true } } })*
        impl<T: Schema> Schema for Option<T> { fn schema() -> SchemaType { SchemaType::Optional { inner: Box::new(T::schema()) } } }
        impl<T: Schema> Schema for Vec<T> { fn schema() -> SchemaType { SchemaType::Array { items: Box::new(T::schema()), max_items: None } } }
    };
}

impl_schemas! {
    prim: {
        () => SchemaType::Union { variants: vec![SchemaType::Null, SchemaType::Object { fields: BTreeMap::new(), strict: true }] };
        bool => SchemaType::Boolean;
        String => SchemaType::String { min_len: None, max_len: None, one_of: None };
        ConfigValue => SchemaType::Any;
        f32 => SchemaType::Number { min: None, max: None, integer: false };
        f64 => SchemaType::Number { min: None, max: None, integer: false };
    }
    maps: BTreeMap, HashMap;
    ints: i8, i16, i32, i64, isize, u8, u16, u32, u64, usize
}

struct Ctx {
    path: String,
    errs: Vec<SchemaError>,
    stop: bool,
}

impl Ctx {
    fn new(path: &str, stop: bool) -> Self {
        Self {
            path: path.into(),
            errs: Vec::new(),
            stop,
        }
    }
    fn done(&self) -> bool {
        self.stop && !self.errs.is_empty()
    }
    fn fail(&mut self, message: String) -> bool {
        self.errs.push(SchemaError {
            path: self.path.clone(),
            message,
        });
        self.stop
    }
    fn at(&mut self, seg: fmt::Arguments<'_>, f: impl FnOnce(&mut Self)) {
        let base = self.path.len();
        let _ = self.path.write_fmt(seg);
        f(self);
        self.path.truncate(base);
    }
}

macro_rules! reject_if {
    ($c:expr, $cond:expr, $($arg:tt)+) => { if $cond && $c.fail(format!($($arg)+)) { return; } };
    ($c:expr, $opt:expr => |$m:ident| $cond:expr, $($arg:tt)+) => {
        if let Some($m) = $opt { reject_if!($c, $cond, $($arg)+); }
    };
}

impl SchemaType {
    pub fn object() -> ObjectBuilder {
        ObjectBuilder {
            fields: BTreeMap::new(),
            strict: true,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Null => "null",
            Self::Boolean => "boolean",
            Self::Number { .. } => "number",
            Self::String { .. } => "string",
            Self::Array { .. } => "array",
            Self::Object { .. } => "object",
            Self::Union { .. } => "union",
            Self::Optional { .. } => "optional",
            Self::Map { .. } => "map",
        }
    }

    pub fn validate(&self, value: &ConfigValue) -> Result<(), SchemaError> {
        let mut c = Ctx::new("$", true);
        self.check(value, &mut c, 0);
        c.errs.into_iter().next().map_or(Ok(()), Err)
    }

    pub fn validate_all(&self, value: &ConfigValue) -> Result<(), Vec<SchemaError>> {
        self.validate_all_at(value, "$")
    }

    pub fn validate_all_at(&self, value: &ConfigValue, path: &str) -> Result<(), Vec<SchemaError>> {
        let mut c = Ctx::new(path, false);
        self.check(value, &mut c, 0);
        if c.errs.is_empty() {
            Ok(())
        } else {
            Err(c.errs)
        }
    }

    fn check(&self, val: &ConfigValue, c: &mut Ctx, d: usize) {
        use ConfigValue as V;
        if c.done() {
            return;
        }
        if d >= MAX_SCHEMA_DEPTH {
            let msg =
                format!("schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})");
            c.fail(msg);
            return;
        }
        match (self, val) {
            (Self::Any, _)
            | (Self::Null, V::Null)
            | (Self::Boolean, V::Bool(_))
            | (Self::Optional { .. }, V::Null) => {}
            (Self::Number { min, max, integer }, V::Int(_) | V::Float(_)) => {
                let (n, lbl) = match val {
                    V::Int(i) => (*i as f64, i.to_string()),
                    V::Float(f) if !f.is_finite() => {
                        c.fail(format!("expected finite number, got {f}"));
                        return;
                    }
                    V::Float(f) => {
                        reject_if!(c, *integer && f.fract() != 0.0, "expected integer, got {f}");
                        (*f, f.to_string())
                    }
                    _ => unreachable!(),
                };
                reject_if!(c, min => |m| n < *m, "{lbl} is below the minimum {m}");
                reject_if!(c, max => |m| n > *m, "{lbl} is above the maximum {m}");
            }
            (
                Self::String {
                    min_len,
                    max_len,
                    one_of,
                },
                V::String(s),
            ) => {
                let len = if s.is_ascii() {
                    s.len()
                } else {
                    s.chars().count()
                };
                reject_if!(c, min_len => |m| len < *m, "string shorter than {m} chars");
                reject_if!(c, max_len => |m| len > *m, "string longer than {m} chars");
                if let Some(a) = one_of
                    && !a.iter().any(|x| x == s)
                {
                    let h = format_did_you_mean(s, a.iter().map(String::as_str));
                    c.fail(format!("value must be one of {a:?}{h}"));
                }
            }
            (Self::Array { items, max_items }, V::Array(a)) => {
                reject_if!(c, max_items => |m| a.len() > *m, "more than {m} items");
                for (i, v) in a.iter().enumerate() {
                    c.at(format_args!("[{i}]"), |c| items.check(v, c, d + 1));
                    if c.done() {
                        return;
                    }
                }
            }
            (Self::Object { fields, strict }, V::Object(entries)) => {
                let mut matched = 0usize;
                for (k, f) in fields {
                    match entries.get(k.as_str()) {
                        Some(v) => {
                            matched += 1;
                            c.at(format_args!(".{k}"), |c| f.schema.check(v, c, d + 1));
                        }
                        None if f.required => {
                            c.fail(format!("missing required field \"{k}\""));
                        }
                        None => {}
                    }
                    if c.done() {
                        return;
                    }
                }
                if *strict && matched != entries.len() {
                    for (u, _) in entries {
                        if !fields.contains_key(u) {
                            let h = format_did_you_mean(u, fields.keys().map(String::as_str));
                            reject_if!(c, true, "unknown field \"{u}\"{h}");
                        }
                    }
                }
            }
            (Self::Map { values }, V::Object(entries)) => {
                for (k, v) in entries {
                    c.at(format_args!(".{k}"), |c| values.check(v, c, d + 1));
                    if c.done() {
                        return;
                    }
                }
            }
            (Self::Union { variants }, v) => {
                let mut reasons = Vec::new();
                for var in variants {
                    let mut vc = Ctx::new(&c.path, true);
                    var.check(v, &mut vc, d + 1);
                    let Some(e0) = vc.errs.pop() else {
                        return;
                    };
                    reasons.push(if e0.path == c.path {
                        e0.message
                    } else {
                        format!("{}: {}", e0.path, e0.message)
                    });
                }
                let suffix = if reasons.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", reasons.join("; "))
                };
                c.fail(format!("no union variant matched a {}{suffix}", v.kind()));
            }
            (Self::Optional { inner }, v) => inner.check(v, c, d + 1),
            (ex, got) => {
                c.fail(format!("expected {}, got {}", ex.name(), got.kind()));
            }
        }
    }
}

#[doc(hidden)]
pub fn format_did_you_mean<'a>(
    target: &str,
    candidates: impl IntoIterator<Item = &'a str>,
) -> String {
    let m = cordis_core::diagnostics::find_closest_services(target, candidates, 2);
    if m.is_empty() {
        return String::new();
    }
    let items: Vec<_> = m.iter().map(|n| format!("\"{n}\"")).collect();
    format!(" (did you mean {}?)", items.join(" or "))
}
