use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::value::LogValue;

/// Default replacement string for redacted values.
pub const DEFAULT_REDACT_CENSOR: &str = "[Redacted]";

/// Maximum nesting depth traversed by declarative path redaction before truncating containers.
pub const DEFAULT_REDACT_MAX_DEPTH: usize = 64;

fn default_redact_censor() -> String {
    DEFAULT_REDACT_CENSOR.to_string()
}

/// Declarative path-based redaction configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactConfig {
    /// Dot-separated paths (supporting `*` and `**` wildcards) to redact.
    #[serde(default)]
    pub paths: Vec<String>,
    /// Replacement string for redacted values (defaults to `"[Redacted]"`).
    #[serde(default = "default_redact_censor")]
    pub censor: String,
    /// When `true`, omit matched keys instead of replacing them with `censor`.
    #[serde(default)]
    pub remove: bool,
}

impl Default for RedactConfig {
    fn default() -> Self {
        Self {
            paths: Vec::new(),
            censor: default_redact_censor(),
            remove: false,
        }
    }
}

impl RedactConfig {
    pub fn new<I, S>(paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            paths: paths.into_iter().map(Into::into).collect(),
            censor: default_redact_censor(),
            remove: false,
        }
    }

    pub fn with_censor(mut self, censor: impl Into<String>) -> Self {
        self.censor = censor.into();
        self
    }

    pub fn with_remove(mut self, remove: bool) -> Self {
        self.remove = remove;
        self
    }
}

/// Immutably merges two binding maps, recursively merging nested [`LogValue::Object`] entries.
pub fn merge_bindings(
    base: &BTreeMap<String, LogValue>,
    overrides: &BTreeMap<String, LogValue>,
) -> BTreeMap<String, LogValue> {
    let mut merged = base.clone();
    for (key, next_val) in overrides {
        match (merged.get(key), next_val) {
            (Some(LogValue::Object(prev_obj)), LogValue::Object(next_obj)) => {
                merged.insert(
                    key.clone(),
                    LogValue::Object(merge_bindings(prev_obj, next_obj)),
                );
            }
            _ => {
                merged.insert(key.clone(), next_val.clone());
            }
        }
    }
    merged
}
