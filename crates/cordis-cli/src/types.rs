use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

/// Error returned when command resolution or argument/option parsing fails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliSyntaxError {
    pub message: String,
    pub command: String,
    pub token: Option<String>,
}

impl CliSyntaxError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            command: String::new(),
            token: None,
        }
    }

    pub fn with_command(mut self, command: impl Into<String>) -> Self {
        if self.command.is_empty() {
            self.command = command.into();
        }
        self
    }

    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token = Some(token.into());
        self
    }
}

impl fmt::Display for CliSyntaxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliSyntaxError {}

/// Typed CLI argument or option value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Value {
    String(String),
    Bool(bool),
    Number(f64),
    Date(String),
    List(Vec<Value>),
    Null,
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) | Self::Date(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Number(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_list(&self) -> Option<&[Value]> {
        match self {
            Self::List(items) => Some(items.as_slice()),
            _ => None,
        }
    }
}

impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Self::String(s.to_string())
    }
}

impl From<String> for Value {
    fn from(s: String) -> Self {
        Self::String(s)
    }
}

impl From<bool> for Value {
    fn from(b: bool) -> Self {
        Self::Bool(b)
    }
}

impl From<f64> for Value {
    fn from(n: f64) -> Self {
        Self::Number(n)
    }
}

impl From<i64> for Value {
    fn from(n: i64) -> Self {
        Self::Number(n as f64)
    }
}

/// Parser callback for a parameter type.
pub type TypeParser = Arc<dyn Fn(&str) -> Result<Value, CliSyntaxError> + Send + Sync>;

/// Parameter type descriptor (built-in or user-defined).
#[derive(Clone)]
pub struct ParamType {
    pub name: Option<String>,
    pub parse: TypeParser,
    pub greedy: bool,
    pub numeric: bool,
}

impl fmt::Debug for ParamType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParamType")
            .field("name", &self.name)
            .field("greedy", &self.greedy)
            .field("numeric", &self.numeric)
            .finish()
    }
}

impl ParamType {
    pub fn new(name: Option<String>, parse: TypeParser, greedy: bool, numeric: bool) -> Self {
        Self {
            name,
            parse,
            greedy,
            numeric,
        }
    }

    pub fn parse(&self, source: &str) -> Result<Value, CliSyntaxError> {
        (self.parse)(source)
    }

    /// Creates an enum validator that accepts only values in `allowed`.
    pub fn from_enum(allowed: Vec<String>) -> Self {
        let name = (!allowed.is_empty()).then(|| allowed.join("|"));
        let parse: TypeParser = Arc::new(move |source: &str| {
            if allowed.iter().any(|item| item == source) {
                Ok(Value::String(source.to_string()))
            } else {
                Err(CliSyntaxError::new(format!(
                    "invalid value: \"{source}\" (expected one of: {})",
                    allowed.join(", ")
                )))
            }
        });
        Self::new(name, parse, false, false)
    }

    /// Creates a custom validator predicate with a display description.
    pub fn from_predicate(
        description: impl Into<String>,
        predicate: impl Fn(&str) -> bool + Send + Sync + 'static,
    ) -> Self {
        let desc = description.into();
        let name = (!desc.is_empty()).then(|| desc.clone());
        let parse: TypeParser = Arc::new(move |source: &str| {
            if predicate(source) {
                Ok(Value::String(source.to_string()))
            } else {
                Err(CliSyntaxError::new(format!(
                    "invalid value: \"{source}\" (expected to match {desc})"
                )))
            }
        });
        Self::new(name, parse, false, false)
    }
}

/// Parses a string as a finite JS-style number (returns `None` on NaN/Infinity/invalid).
pub fn parse_js_number(source: &str) -> Option<f64> {
    let trimmed = source.trim();
    if trimmed.is_empty() {
        return Some(0.0);
    }
    let val = trimmed.parse::<f64>().ok()?;
    if val.is_finite() {
        Some(val)
    } else {
        None
    }
}

/// Returns the default built-in parameter types matching `packages/cli/src/index.ts:L110-L142`.
pub fn builtin_types() -> Vec<(String, ParamType)> {
    vec![
        (
            "string".to_string(),
            ParamType::new(
                Some("string".to_string()),
                Arc::new(|s| Ok(Value::String(s.to_string()))),
                false,
                false,
            ),
        ),
        (
            "text".to_string(),
            ParamType::new(
                Some("text".to_string()),
                Arc::new(|s| Ok(Value::String(s.to_string()))),
                true,
                false,
            ),
        ),
        (
            "boolean".to_string(),
            ParamType::new(
                Some("boolean".to_string()),
                Arc::new(|_| Ok(Value::Bool(true))),
                false,
                false,
            ),
        ),
        (
            "number".to_string(),
            ParamType::new(
                Some("number".to_string()),
                Arc::new(|s| {
                    parse_js_number(s)
                        .map(Value::Number)
                        .ok_or_else(|| CliSyntaxError::new(format!("invalid number: \"{s}\"")))
                }),
                false,
                true,
            ),
        ),
        (
            "integer".to_string(),
            ParamType::new(
                Some("integer".to_string()),
                Arc::new(|s| match parse_js_number(s) {
                    Some(v) if v.floor() == v => Ok(Value::Number(v)),
                    _ => Err(CliSyntaxError::new(format!("invalid integer: \"{s}\""))),
                }),
                false,
                true,
            ),
        ),
        (
            "posint".to_string(),
            ParamType::new(
                Some("posint".to_string()),
                Arc::new(|s| match parse_js_number(s) {
                    Some(v) if v.floor() == v && v > 0.0 => Ok(Value::Number(v)),
                    _ => Err(CliSyntaxError::new(format!(
                        "invalid positive integer: \"{s}\""
                    ))),
                }),
                false,
                true,
            ),
        ),
        (
            "natural".to_string(),
            ParamType::new(
                Some("natural".to_string()),
                Arc::new(|s| match parse_js_number(s) {
                    Some(v) if v.floor() == v && v >= 0.0 => Ok(Value::Number(v)),
                    _ => Err(CliSyntaxError::new(format!(
                        "invalid natural number: \"{s}\""
                    ))),
                }),
                false,
                true,
            ),
        ),
        (
            "date".to_string(),
            ParamType::new(
                Some("date".to_string()),
                Arc::new(|s| {
                    if is_valid_date_string(s) {
                        Ok(Value::Date(s.to_string()))
                    } else {
                        Err(CliSyntaxError::new(format!("invalid date: \"{s}\"")))
                    }
                }),
                false,
                false,
            ),
        ),
    ]
}

fn is_valid_date_string(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return false;
    }
    // Accept ISO date `YYYY-MM-DD` (with optional `T...` or ` HH:MM...`), `MM-DD`, or `HH:MM(:SS)?`.
    let date_part = trimmed.split(['T', ' ']).next().unwrap_or("");
    let parts: Vec<&str> = date_part.split('-').collect();
    if parts.len() == 3 {
        let Ok(year) = parts[0].parse::<u32>() else {
            return false;
        };
        let Ok(month) = parts[1].parse::<u32>() else {
            return false;
        };
        let Ok(day) = parts[2].parse::<u32>() else {
            return false;
        };
        return (1..=9999).contains(&year) && (1..=12).contains(&month) && (1..=31).contains(&day);
    }
    if parts.len() == 2 {
        let Ok(month) = parts[0].parse::<u32>() else {
            return false;
        };
        let Ok(day) = parts[1].parse::<u32>() else {
            return false;
        };
        return (1..=12).contains(&month) && (1..=31).contains(&day);
    }
    let time_parts: Vec<&str> = date_part.split(':').collect();
    if (2..=3).contains(&time_parts.len()) {
        let Ok(h) = time_parts[0].parse::<u32>() else {
            return false;
        };
        let Ok(m) = time_parts[1].parse::<u32>() else {
            return false;
        };
        let s_ok = time_parts
            .get(2)
            .map(|sec| sec.parse::<u32>().map(|v| v < 60).unwrap_or(false))
            .unwrap_or(true);
        return h < 24 && m < 60 && s_ok;
    }
    false
}
