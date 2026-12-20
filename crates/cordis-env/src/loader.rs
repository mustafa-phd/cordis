use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::parser::{expand_env, parse_dotenv};

/// Configuration for the Cordis environment loader.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvConfig {
    /// Also assign variables loaded from `.env` files to the process environment while active.
    pub populate: bool,
}

/// Error returned while reading `.env` files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvError {
    /// File does not exist; skipped during `.env` cascade loading.
    NotFound(String),
    /// Access to the file was denied.
    PermissionDenied(String),
    /// Any other I/O error.
    Io(String),
}

impl fmt::Display for EnvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(path) => write!(f, "file not found: {path}"),
            Self::PermissionDenied(msg) => write!(f, "permission denied: {msg}"),
            Self::Io(msg) => write!(f, "io error: {msg}"),
        }
    }
}

impl std::error::Error for EnvError {}

/// Minimal file-reading abstraction so `.env` loading stays pure and WASM-compatible.
pub trait FileReader {
    fn read_to_string(&self, path: &str) -> Result<String, EnvError>;
}

/// In-memory [`FileReader`] backed by a map of relative paths to file contents.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MemoryFileReader {
    files: BTreeMap<String, String>,
}

impl MemoryFileReader {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, path: impl Into<String>, content: impl Into<String>) -> &mut Self {
        self.files
            .insert(normalize_path(&path.into()), content.into());
        self
    }

    pub fn write(&mut self, path: impl Into<String>, content: impl Into<String>) {
        self.files
            .insert(normalize_path(&path.into()), content.into());
    }
}

impl FileReader for MemoryFileReader {
    fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
        let normalized = normalize_path(path);
        self.files
            .get(&normalized)
            .cloned()
            .ok_or_else(|| EnvError::NotFound(path.to_string()))
    }
}

fn normalize_path(path: &str) -> String {
    path.strip_prefix("./").unwrap_or(path).to_string()
}

/// Native filesystem [`FileReader`] rooted at a base directory.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone)]
pub struct FsFileReader {
    base_dir: std::path::PathBuf,
}

#[cfg(not(target_arch = "wasm32"))]
impl FsFileReader {
    pub fn new(base_dir: impl Into<std::path::PathBuf>) -> Self {
        Self {
            base_dir: base_dir.into(),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl FileReader for FsFileReader {
    fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
        let full = self.base_dir.join(path);
        match std::fs::read_to_string(&full) {
            Ok(content) => Ok(content),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Err(EnvError::NotFound(full.display().to_string()))
            }
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => Err(
                EnvError::PermissionDenied(format!("{}: {err}", full.display())),
            ),
            Err(err) => Err(EnvError::Io(format!("{}: {err}", full.display()))),
        }
    }
}

/// Read-only frozen environment map produced by [`load_env_with_reader`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvMap {
    values: BTreeMap<String, String>,
}

impl EnvMap {
    pub fn new(values: BTreeMap<String, String>) -> Self {
        Self { values }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.values.get(key).map(String::as_str)
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.values.contains_key(key)
    }

    pub fn len(&self) -> usize {
        self.values.len()
    }

    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.values.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    pub fn as_map(&self) -> &BTreeMap<String, String> {
        &self.values
    }

    /// Encodes the environment map using compact `postcard` binary serialization.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Decodes an [`EnvMap`] from `postcard` binary bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

/// Result of loading `.env` files, separating the final merged map from the keys
/// that originated from `.env` files (used by `populate`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadedEnv {
    /// Final read-only environment map (process env + expanded `.env` files).
    pub env: EnvMap,
    /// Keys that were defined in one or more loaded `.env` files.
    pub file_keys: Vec<String>,
}

/// Loads `.env` files in priority order using `reader` and merges them with `process_env`.
///
/// Priority order (low to high):
/// 1. `./.env`
/// 2. `./.env.local`
/// 3. `./.env.{mode}`
/// 4. `./.env.{mode}.local`
///
/// Missing files (`EnvError::NotFound`) are skipped. Any other error aborts loading.
pub fn load_env_with_reader(
    reader: &dyn FileReader,
    process_env: &BTreeMap<String, String>,
) -> Result<LoadedEnv, EnvError> {
    let mode = process_env
        .get("NODE_ENV")
        .map(String::as_str)
        .unwrap_or("development");

    let files = [
        "./.env".to_string(),
        "./.env.local".to_string(),
        format!("./.env.{mode}"),
        format!("./.env.{mode}.local"),
    ];

    let mut merged_entries: Vec<(String, String)> = Vec::new();
    for file in &files {
        match reader.read_to_string(file) {
            Ok(content) => {
                for (key, value) in parse_dotenv(&content) {
                    if let Some(existing) = merged_entries.iter_mut().find(|(k, _)| k == &key) {
                        existing.1 = value;
                    } else {
                        merged_entries.push((key, value));
                    }
                }
            }
            Err(EnvError::NotFound(_)) => continue,
            Err(err) => return Err(err),
        }
    }

    let file_keys: Vec<String> = merged_entries.iter().map(|(k, _)| k.clone()).collect();
    let expanded = expand_env(&merged_entries, process_env);

    Ok(LoadedEnv {
        env: EnvMap::new(expanded),
        file_keys,
    })
}

/// Convenience wrapper that loads `.env` files from a base directory on native targets
/// using `std::env::vars()` as the process environment.
#[cfg(not(target_arch = "wasm32"))]
pub fn load_env(base_dir: impl Into<std::path::PathBuf>) -> Result<LoadedEnv, EnvError> {
    let reader = FsFileReader::new(base_dir);
    let process_env: BTreeMap<String, String> = std::env::vars().collect();
    load_env_with_reader(&reader, &process_env)
}
