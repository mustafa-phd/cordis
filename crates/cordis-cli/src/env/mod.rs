//! Environment file loader for Cordis (`.env` cascade, variable expansion, and byte-size units).

pub mod parser;

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use serde::{Deserialize, Serialize};

pub use parser::{
    EnvParseDiagnostic, EnvParseDiagnosticKind, MAX_EXPANDED_VALUE_BYTES, MAX_EXPANSION_DEPTH,
    ParsedDotenv, ParsedEnvEntry, expand_env, parse_dotenv, parse_dotenv_with_diagnostics,
};

/// Default maximum `.env` file size read by [`FsFileReader`] (1 MiB).
pub const DEFAULT_MAX_ENV_FILE_BYTES: usize = 1024 * 1024;

/// Structured error returned by [`parse_byte_size`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ParseUnitError {
    Empty,
    Negative,
    MissingValue,
    UnknownUnit(String),
    Overflow,
}

impl fmt::Display for ParseUnitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty value"),
            Self::Negative => f.write_str("negative values are not allowed"),
            Self::MissingValue => f.write_str("missing numeric value"),
            Self::UnknownUnit(u) if u.is_empty() => f.write_str("missing unit suffix"),
            Self::UnknownUnit(u) => write!(f, "unknown unit \"{u}\""),
            Self::Overflow => f.write_str("value overflows supported range"),
        }
    }
}

impl std::error::Error for ParseUnitError {}

/// Parses a human-readable binary byte size (`b`, `kb`/`kib`, `mb`/`mib`, `gb`/`gib`, `tb`/`tib`).
pub fn parse_byte_size(input: &str) -> Result<u64, ParseUnitError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(ParseUnitError::Empty);
    }
    let bytes = trimmed.as_bytes();
    if bytes[0] == b'-' {
        return Err(ParseUnitError::Negative);
    }
    let (mut i, mut count) = (0, 0u64);
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        count = count
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(bytes[i] - b'0')))
            .ok_or(ParseUnitError::Overflow)?;
        i += 1;
    }
    if i == 0 {
        return Err(ParseUnitError::MissingValue);
    }
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let unit = &trimmed[i..];
    let mult: u64 = match unit.to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "kb" | "kib" => 1 << 10,
        "mb" | "mib" => 1 << 20,
        "gb" | "gib" => 1 << 30,
        "tb" | "tib" => 1 << 40,
        _ => return Err(ParseUnitError::UnknownUnit(unit.to_string())),
    };
    count.checked_mul(mult).ok_or(ParseUnitError::Overflow)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvValueSource {
    File { file: String, line: usize },
    ProcessEnv,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvConfig {
    #[serde(default)]
    pub populate: bool,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub env_dir: Option<String>,
    #[serde(default)]
    pub env_file_path: Vec<String>,
    #[serde(default)]
    pub env_prefix: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvError {
    NotFound(String),
    PermissionDenied(String),
    Io(String),
    Config(String),
}

impl fmt::Display for EnvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(p) => write!(f, "file not found: {p}"),
            Self::PermissionDenied(m) => write!(f, "permission denied: {m}"),
            Self::Io(m) => write!(f, "io error: {m}"),
            Self::Config(m) => write!(f, "invalid configuration: {m}"),
        }
    }
}

impl std::error::Error for EnvError {}

/// Minimal file-reading abstraction so `.env` loading stays pure and WASM-compatible.
pub trait FileReader {
    fn read_to_string(&self, path: &str) -> Result<String, EnvError>;
}

/// Path-confined native filesystem [`FileReader`] rooted at `base_dir`.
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
pub(crate) fn read_bounded_regular_file(
    target: &std::path::Path,
    display_path: &std::path::Path,
    max_bytes: usize,
) -> Result<String, EnvError> {
    use std::io::{ErrorKind, Read};

    let disp = display_path.display();
    let io = |e: std::io::Error| match e.kind() {
        ErrorKind::NotFound => EnvError::NotFound(disp.to_string()),
        ErrorKind::PermissionDenied => EnvError::PermissionDenied(format!("{disp}: {e}")),
        _ => EnvError::Io(format!("{disp}: {e}")),
    };
    let ensure_file = |m: std::fs::Metadata| {
        m.is_file()
            .then_some(())
            .ok_or_else(|| EnvError::Io(format!("{disp}: not a regular file")))
    };
    // Check metadata before open to avoid blocking on FIFOs.
    ensure_file(std::fs::metadata(target).map_err(io)?)?;
    let file = std::fs::File::open(target).map_err(io)?;
    ensure_file(file.metadata().map_err(io)?)?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1) as u64)
        .read_to_end(&mut buf)
        .map_err(io)?;
    if buf.len() > max_bytes {
        return Err(EnvError::Io(format!(
            "{disp}: file exceeds maximum allowed size of {max_bytes} bytes"
        )));
    }
    String::from_utf8(buf).map_err(|e| EnvError::Io(format!("{disp}: {e}")))
}

#[cfg(not(target_arch = "wasm32"))]
impl FileReader for FsFileReader {
    fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
        use std::io::ErrorKind;
        use std::path::{Component, Path};

        if path.as_bytes().contains(&0) {
            return Err(EnvError::PermissionDenied(format!(
                "{path}: path contains NUL byte"
            )));
        }
        let rel = Path::new(path);
        if rel.is_absolute()
            || rel.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            return Err(EnvError::PermissionDenied(format!(
                "{path}: path escapes base directory"
            )));
        }
        let full = self.base_dir.join(rel);
        let io = |e: std::io::Error| match e.kind() {
            ErrorKind::NotFound => EnvError::NotFound(full.display().to_string()),
            ErrorKind::PermissionDenied => {
                EnvError::PermissionDenied(format!("{}: {e}", full.display()))
            }
            _ => EnvError::Io(format!("{}: {e}", full.display())),
        };
        let canon_base = std::fs::canonicalize(&self.base_dir).map_err(io)?;
        let canon_target = std::fs::canonicalize(&full).map_err(io)?;
        if !canon_target.starts_with(&canon_base) {
            return Err(EnvError::PermissionDenied(format!(
                "{}: path escapes base directory",
                full.display()
            )));
        }
        read_bounded_regular_file(&canon_target, &full, DEFAULT_MAX_ENV_FILE_BYTES)
    }
}

/// Read-only frozen environment map with automatic secret redaction in `Debug`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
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

    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    pub fn as_map(&self) -> &BTreeMap<String, String> {
        &self.values
    }
}

impl fmt::Debug for EnvMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        for (k, v) in &self.values {
            if is_sensitive_key(k) {
                map.entry(k, &"[REDACTED]");
            } else {
                map.entry(k, v);
            }
        }
        map.finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadedEnv {
    pub env: EnvMap,
    pub file_keys: Vec<String>,
    #[serde(default)]
    pub typed: BTreeMap<String, ()>,
    #[serde(default)]
    pub diagnostics: Vec<EnvParseDiagnostic>,
    #[serde(default)]
    pub sources: BTreeMap<String, EnvValueSource>,
}

/// Returns `true` if `key` matches known sensitive-key markers and should be redacted.
pub fn is_sensitive_key(key: &str) -> bool {
    const MARKERS: &[&str] = &[
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "PRIVATE",
        "CREDENTIAL",
        "AUTH",
        "API_KEY",
        "ACCESS_KEY",
        "SIGNING_KEY",
        "ENCRYPTION_KEY",
    ];
    let upper = key.to_ascii_uppercase();
    MARKERS.iter().any(|m| upper.contains(m))
}

fn validate_rel_path(raw: &str, field: &str) -> Result<(), EnvError> {
    let b = raw.as_bytes();
    let msg = if b.contains(&0) {
        "must not contain NUL bytes"
    } else if b.contains(&b'\\') {
        "must not contain backslashes"
    } else if raw.starts_with('/') || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':') {
        "must be a relative path"
    } else if raw.split('/').any(|s| s == "..") {
        "must not contain '..' components"
    } else {
        return Ok(());
    };
    Err(EnvError::Config(format!("{field} {msg}")))
}

fn dir_prefix(env_dir: Option<&str>) -> Result<String, EnvError> {
    let Some(raw) = env_dir.map(str::trim) else {
        return Ok("./".into());
    };
    if raw.is_empty() || raw == "." || raw == "./" {
        return Ok("./".into());
    }
    validate_rel_path(raw, "env_dir")?;
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(EnvError::Config("env_dir must be a relative path".into()));
    }
    Ok(format!("{trimmed}/"))
}

/// Validates and resolves ordered `.env` candidate paths (low to high priority).
pub fn try_resolve_env_files(
    config: &EnvConfig,
    process_env: &BTreeMap<String, String>,
) -> Result<Vec<String>, EnvError> {
    let prefix = dir_prefix(config.env_dir.as_deref())?;
    if !config.env_file_path.is_empty() {
        return config
            .env_file_path
            .iter()
            .map(|p| p.trim())
            .filter(|p| !p.is_empty())
            .map(|p| {
                validate_rel_path(p, "env_file_path")?;
                Ok(if p.starts_with("./") || prefix == "./" {
                    p.to_string()
                } else {
                    format!("{prefix}{p}")
                })
            })
            .collect();
    }
    let mode = config
        .mode
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .or_else(|| {
            process_env
                .get("CORDIS_ENV")
                .map(|m| m.trim())
                .filter(|m| !m.is_empty())
        })
        .unwrap_or("development");
    let b = mode.as_bytes();
    if b.iter().any(|&c| matches!(c, 0 | b'/' | b'\\')) || b.windows(2).any(|w| w == b"..") {
        return Err(EnvError::Config(format!(
            "invalid mode {mode:?}: must not contain '/', '\\\\', '..', or NUL bytes"
        )));
    }
    Ok(vec![
        format!("{prefix}.env"),
        format!("{prefix}.env.local"),
        format!("{prefix}.env.{mode}"),
        format!("{prefix}.env.{mode}.local"),
    ])
}

/// Loads pre-resolved `.env` `files` in priority order, merges beneath `process_env`,
/// and applies prefix rules.
///
/// Callers with untrusted configuration inputs should use [`load_env_with_config`], which
/// validates and confines paths via [`try_resolve_env_files`].
pub fn load_env_from_files(
    reader: &dyn FileReader,
    process_env: &BTreeMap<String, String>,
    files: &[String],
    explicit: bool,
    config: &EnvConfig,
) -> Result<LoadedEnv, EnvError> {
    if explicit && files.is_empty() {
        return Err(EnvError::Config(
            "env_file_path must contain at least one non-empty file path".into(),
        ));
    }

    let mut merged: Vec<(String, String)> = Vec::new();
    let mut indices: HashMap<String, usize> = HashMap::new();
    let mut sources: HashMap<String, EnvValueSource> = HashMap::new();
    let mut diagnostics = Vec::new();

    for file in files {
        match reader.read_to_string(file) {
            Ok(content) => {
                let parsed = parse_dotenv_with_diagnostics(&content, Some(file));
                diagnostics.extend(parsed.diagnostics);
                for entry in parsed.entries {
                    sources.insert(
                        entry.key.clone(),
                        EnvValueSource::File {
                            file: file.clone(),
                            line: entry.line,
                        },
                    );
                    if let Some(&idx) = indices.get(&entry.key) {
                        merged[idx].1 = entry.value;
                    } else {
                        indices.insert(entry.key.clone(), merged.len());
                        merged.push((entry.key, entry.value));
                    }
                }
            }
            Err(EnvError::NotFound(_)) if !explicit => continue,
            Err(err) => return Err(err),
        }
    }

    for k in process_env.keys() {
        sources.insert(k.clone(), EnvValueSource::ProcessEnv);
    }

    let mut file_keys: Vec<String> = merged.iter().map(|(k, _)| k.clone()).collect();
    let mut expanded = expand_env(&merged, process_env);

    if !config.env_prefix.is_empty() {
        let prefixes: Vec<&str> = config
            .env_prefix
            .iter()
            .map(String::as_str)
            .filter(|p| !p.is_empty())
            .collect();
        let keep = |k: &str| prefixes.iter().any(|p| k.starts_with(p));
        expanded.retain(|k, _| keep(k));
        file_keys.retain(|k| keep(k));
        sources.retain(|k, _| keep(k));
    }

    Ok(LoadedEnv {
        env: EnvMap::new(expanded),
        file_keys,
        typed: BTreeMap::new(),
        diagnostics,
        sources: sources.into_iter().collect(),
    })
}

/// Loads `.env` files in priority order, merges beneath `process_env`, and applies prefix rules.
pub fn load_env_with_config(
    reader: &dyn FileReader,
    process_env: &BTreeMap<String, String>,
    config: &EnvConfig,
) -> Result<LoadedEnv, EnvError> {
    let explicit = !config.env_file_path.is_empty();
    let files = try_resolve_env_files(config, process_env)?;
    load_env_from_files(reader, process_env, &files, explicit, config)
}
