use std::fmt;

use serde::de::DeserializeOwned;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigExtractError {
    path: String,
    message: String,
}

impl ConfigExtractError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            path: "$".into(),
            message: message.into(),
        }
    }

    pub(crate) fn missing_key(key: &str) -> Self {
        Self::new(format!("missing required key `{key}`")).with_key(key)
    }

    pub(crate) fn with_key(mut self, key: &str) -> Self {
        let simple = key.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        let seg = if simple {
            format!(".{key}")
        } else {
            format!("[\"{}\"]", key.replace('\\', "\\\\").replace('"', "\\\""))
        };
        self.path.insert_str(1, &seg);
        self
    }

    pub fn message(&self) -> &str {
        &self.message
    }
    pub fn format_path(&self) -> &str {
        &self.path
    }
}

impl fmt::Display for ConfigExtractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

impl std::error::Error for ConfigExtractError {}

#[cfg(target_arch = "wasm32")]
use serde_json::{from_slice, to_vec};
#[cfg(not(target_arch = "wasm32"))]
use sonic_rs::{from_slice, to_vec};

pub(crate) fn roundtrip<S: serde::Serialize, T: DeserializeOwned>(
    src: &S,
) -> Result<T, ConfigExtractError> {
    let err = |e| ConfigExtractError::new(format!("{e}"));
    from_slice(&to_vec(src).map_err(err)?).map_err(err)
}
