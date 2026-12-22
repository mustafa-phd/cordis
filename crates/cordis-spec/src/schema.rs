use std::collections::{BTreeMap, HashMap, HashSet};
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
        c.errs.is_empty().then_some(()).ok_or(c.errs)
    }

    fn check(&self, val: &ConfigValue, c: &mut Ctx, d: usize) {
        use ConfigValue as V;
        if c.done() {
            return;
        }
        if d >= MAX_SCHEMA_DEPTH {
            c.fail(format!(
                "schema validation nesting depth exceeded (limit: {MAX_SCHEMA_DEPTH})"
            ));
            return;
        }
        match (self, val) {
            (Self::Any, _)
            | (Self::Null, V::Null)
            | (Self::Boolean, V::Bool(_))
            | (Self::Optional { .. }, V::Null) => {}
            (Self::Number { min, max, .. }, V::Int(i)) => {
                let n = *i as f64;
                reject_if!(c, min => |m| n < *m, "{i} is below the minimum {m}");
                reject_if!(c, max => |m| n > *m, "{i} is above the maximum {m}");
            }
            (Self::Number { min, max, integer }, V::Float(f)) => {
                if !f.is_finite() {
                    c.fail(format!("expected finite number, got {f}"));
                    return;
                }
                reject_if!(c, *integer && f.fract() != 0.0, "expected integer, got {f}");
                reject_if!(c, min => |m| *f < *m, "{f} is below the minimum {m}");
                reject_if!(c, max => |m| *f > *m, "{f} is above the maximum {m}");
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
                    let h = did_you_mean(s, a.iter().map(String::as_str));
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
                        None if f.required => _ = c.fail(format!("missing required field \"{k}\"")),
                        None => {}
                    }
                    if c.done() {
                        return;
                    }
                }
                if *strict && matched != entries.len() {
                    for (u, _) in entries {
                        if !fields.contains_key(u) {
                            let h = did_you_mean(u, fields.keys().map(String::as_str));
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
                    let Some(e0) = vc.errs.pop() else { return };
                    reasons.push(if e0.path == c.path {
                        e0.message
                    } else {
                        format!("{}: {}", e0.path, e0.message)
                    });
                }
                let s = if reasons.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", reasons.join("; "))
                };
                c.fail(format!("no union variant matched a {}{s}", v.kind()));
            }
            (Self::Optional { inner }, v) => inner.check(v, c, d + 1),
            (ex, got) => _ = c.fail(format!("expected {}, got {}", ex.name(), got.kind())),
        }
    }
}

fn bounded_levenshtein(a: &[char], b: &[char], max_distance: usize) -> Option<usize> {
    if a.len().abs_diff(b.len()) > max_distance {
        return None;
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        curr[0] = i + 1;
        let mut row_min = curr[0];
        for (j, cb) in b.iter().enumerate() {
            curr[j + 1] = (prev[j + 1] + 1)
                .min(curr[j] + 1)
                .min(prev[j] + usize::from(ca != cb));
            row_min = row_min.min(curr[j + 1]);
        }
        if row_min > max_distance {
            return None;
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    (prev[b.len()] <= max_distance).then_some(prev[b.len()])
}

fn did_you_mean<'a>(target: &str, cands: impl IntoIterator<Item = &'a str>) -> String {
    const MAX_DISTANCE: usize = 2;
    let target_len = target.chars().count();
    let mut target_chars: Option<Vec<char>> = None;
    let mut seen = HashSet::new();
    let mut matches: Vec<(&'a str, usize)> = Vec::new();
    for c in cands {
        if c == target || !seen.insert(c) {
            continue;
        }
        if c.chars().count().abs_diff(target_len) > MAX_DISTANCE {
            continue;
        }
        let a = target_chars.get_or_insert_with(|| target.chars().collect());
        let b: Vec<char> = c.chars().collect();
        if let Some(dist) = bounded_levenshtein(a, &b, MAX_DISTANCE) {
            matches.push((c, dist));
        }
    }
    if matches.is_empty() {
        return String::new();
    }
    matches.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(b.0)));
    let items: Vec<_> = matches.iter().map(|(n, _)| format!("\"{n}\"")).collect();
    format!(" (did you mean {}?)", items.join(" or "))
}
