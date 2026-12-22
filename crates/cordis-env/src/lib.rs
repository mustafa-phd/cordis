#![forbid(unsafe_code)]

//! Environment file loader for Cordis (`.env` cascade, variable expansion, validation, and units).

pub mod parser;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

pub use parser::{
    EnvParseDiagnostic, EnvParseDiagnosticKind, MAX_EXPANDED_VALUE_BYTES, MAX_EXPANSION_DEPTH,
    ParsedDotenv, ParsedEnvEntry, expand_env, parse_dotenv, parse_dotenv_with_diagnostics,
};

/// Default maximum `.env` file size read by [`FsFileReader`] (1 MiB).
pub const DEFAULT_MAX_ENV_FILE_BYTES: usize = 1024 * 1024;

/// Structured error returned by [`parse_duration`] and [`parse_byte_size`].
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

/// Parses a human-readable duration (`ns`, `us`, `ms`, `s`, `m`, `h`, `d`; compound forms allowed).
pub fn parse_duration(input: &str) -> Result<Duration, ParseUnitError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(ParseUnitError::Empty);
    }
    let bytes = trimmed.as_bytes();
    let (mut i, mut total_secs, mut total_nanos) = (0, 0u64, 0u32);
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i == bytes.len() {
            break;
        }
        if bytes[i] == b'-' {
            return Err(ParseUnitError::Negative);
        }
        let start = i;
        let mut val = 0u64;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            val = val
                .checked_mul(10)
                .and_then(|v| v.checked_add(u64::from(bytes[i] - b'0')))
                .ok_or(ParseUnitError::Overflow)?;
            i += 1;
        }
        if i == start {
            return Err(ParseUnitError::MissingValue);
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let u_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_digit()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'-'
        {
            i += 1;
        }
        let unit = &trimmed[u_start..i];
        let (add_s, add_ns) = if unit.eq_ignore_ascii_case("ns") {
            (val / 1_000_000_000, (val % 1_000_000_000) as u32)
        } else if unit.eq_ignore_ascii_case("us") {
            (val / 1_000_000, ((val % 1_000_000) * 1_000) as u32)
        } else if unit.eq_ignore_ascii_case("ms") {
            (val / 1_000, ((val % 1_000) * 1_000_000) as u32)
        } else if unit.eq_ignore_ascii_case("s") {
            (val, 0)
        } else if unit.eq_ignore_ascii_case("m") {
            (val.checked_mul(60).ok_or(ParseUnitError::Overflow)?, 0)
        } else if unit.eq_ignore_ascii_case("h") {
            (val.checked_mul(3_600).ok_or(ParseUnitError::Overflow)?, 0)
        } else if unit.eq_ignore_ascii_case("d") {
            (val.checked_mul(86_400).ok_or(ParseUnitError::Overflow)?, 0)
        } else {
            return Err(ParseUnitError::UnknownUnit(unit.to_string()));
        };
        let ns = total_nanos + add_ns;
        let (carry, next_ns) = if ns >= 1_000_000_000 {
            (1, ns - 1_000_000_000)
        } else {
            (0, ns)
        };
        total_secs = total_secs
            .checked_add(add_s)
            .and_then(|s| s.checked_add(carry))
            .ok_or(ParseUnitError::Overflow)?;
        total_nanos = next_ns;
    }
    Ok(Duration::new(total_secs, total_nanos))
}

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
    let mult: u64 = if unit.is_empty() || unit.eq_ignore_ascii_case("b") {
        1
    } else if unit.eq_ignore_ascii_case("kb") || unit.eq_ignore_ascii_case("kib") {
        1 << 10
    } else if unit.eq_ignore_ascii_case("mb") || unit.eq_ignore_ascii_case("mib") {
        1 << 20
    } else if unit.eq_ignore_ascii_case("gb") || unit.eq_ignore_ascii_case("gib") {
        1 << 30
    } else if unit.eq_ignore_ascii_case("tb") || unit.eq_ignore_ascii_case("tib") {
        1 << 40
    } else {
        return Err(ParseUnitError::UnknownUnit(unit.to_string()));
    };
    count.checked_mul(mult).ok_or(ParseUnitError::Overflow)
}

/// Lightweight byte-count wrapper (compact `u64` in binary formats, accepts strings in human-readable formats).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct ByteSize(pub u64);

impl<'de> serde::Deserialize<'de> for ByteSize {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = ByteSize;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a byte size string or unsigned integer")
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(ByteSize(v))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                u64::try_from(v)
                    .map(ByteSize)
                    .map_err(|_| E::custom(ParseUnitError::Negative))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                parse_byte_size(v).map(ByteSize).map_err(E::custom)
            }
        }
        if d.is_human_readable() {
            d.deserialize_any(V)
        } else {
            d.deserialize_u64(V)
        }
    }
}

impl ByteSize {
    #[inline]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl FromStr for ByteSize {
    type Err = ParseUnitError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_byte_size(s).map(Self)
    }
}

impl fmt::Display for ByteSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}B", self.0)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvValueType {
    #[default]
    String,
    Int,
    Float,
    Bool,
    Duration,
    ByteSize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum EnvCoercedValue {
    String(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Duration(Duration),
    ByteSize(ByteSize),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvFieldSchema {
    #[serde(default)]
    pub value_type: EnvValueType,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub allowed_values: Vec<String>,
    #[serde(default)]
    pub secret: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvSchema {
    pub fields: BTreeMap<String, EnvFieldSchema>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvValueSource {
    File { file: String, line: usize },
    ProcessEnv,
    SchemaDefault,
}

impl fmt::Display for EnvValueSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File { file, line } => write!(f, "{file}:{line}"),
            Self::ProcessEnv => f.write_str("process_env"),
            Self::SchemaDefault => f.write_str("schema default"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvValidationIssue {
    pub key: String,
    pub path: String,
    pub message: String,
    #[serde(default)]
    pub source: Option<EnvValueSource>,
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
    pub schema: Option<EnvSchema>,
    #[serde(default)]
    pub env_prefix: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvError {
    NotFound(String),
    PermissionDenied(String),
    Io(String),
    Validation(Vec<EnvValidationIssue>),
    Config(String),
}

impl fmt::Display for EnvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(p) => write!(f, "file not found: {p}"),
            Self::PermissionDenied(m) => write!(f, "permission denied: {m}"),
            Self::Io(m) => write!(f, "io error: {m}"),
            Self::Validation(issues) => {
                f.write_str("environment validation failed:")?;
                for i in issues {
                    match &i.source {
                        Some(s) => write!(f, "\n  - {} ({}) [{s}]: {}", i.key, i.path, i.message)?,
                        None => write!(f, "\n  - {} ({}): {}", i.key, i.path, i.message)?,
                    }
                }
                Ok(())
            }
            Self::Config(m) => write!(f, "invalid configuration: {m}"),
        }
    }
}

impl std::error::Error for EnvError {}

/// Minimal file-reading abstraction so `.env` loading stays pure and WASM-compatible.
pub trait FileReader {
    fn read_to_string(&self, path: &str) -> Result<String, EnvError>;
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MemoryFileReader {
    files: BTreeMap<String, String>,
}

impl MemoryFileReader {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, path: impl Into<String>, content: impl Into<String>) -> &mut Self {
        let p = path.into();
        self.files.insert(
            p.strip_prefix("./").unwrap_or(&p).to_string(),
            content.into(),
        );
        self
    }
}

impl FileReader for MemoryFileReader {
    fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
        let key = path.strip_prefix("./").unwrap_or(path);
        self.files
            .get(key)
            .cloned()
            .ok_or_else(|| EnvError::NotFound(path.to_string()))
    }
}

/// Path-confined native filesystem [`FileReader`] rooted at `base_dir`.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone)]
pub struct FsFileReader {
    base_dir: std::path::PathBuf,
    max_bytes: usize,
}

#[cfg(not(target_arch = "wasm32"))]
impl FsFileReader {
    pub fn new(base_dir: impl Into<std::path::PathBuf>) -> Self {
        Self {
            base_dir: base_dir.into(),
            max_bytes: DEFAULT_MAX_ENV_FILE_BYTES,
        }
    }

    pub fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn map_io_err(full: &std::path::Path, err: std::io::Error) -> EnvError {
    match err.kind() {
        std::io::ErrorKind::NotFound => EnvError::NotFound(full.display().to_string()),
        std::io::ErrorKind::PermissionDenied => {
            EnvError::PermissionDenied(format!("{}: {err}", full.display()))
        }
        _ => EnvError::Io(format!("{}: {err}", full.display())),
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl FileReader for FsFileReader {
    fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
        use std::io::Read;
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
        let canon_base = std::fs::canonicalize(&self.base_dir).map_err(|e| map_io_err(&full, e))?;
        let canon_target = std::fs::canonicalize(&full).map_err(|e| map_io_err(&full, e))?;
        if !canon_target.starts_with(&canon_base) {
            return Err(EnvError::PermissionDenied(format!(
                "{}: path escapes base directory",
                full.display()
            )));
        }
        // Check metadata before open to avoid blocking on FIFOs.
        if !std::fs::metadata(&canon_target)
            .map_err(|e| map_io_err(&full, e))?
            .is_file()
        {
            return Err(EnvError::Io(format!(
                "{}: not a regular file",
                full.display()
            )));
        }
        let file = std::fs::File::open(&canon_target).map_err(|e| map_io_err(&full, e))?;
        if !file.metadata().map_err(|e| map_io_err(&full, e))?.is_file() {
            return Err(EnvError::Io(format!(
                "{}: not a regular file",
                full.display()
            )));
        }
        let mut buf = Vec::new();
        file.take(self.max_bytes.saturating_add(1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| map_io_err(&full, e))?;
        if buf.len() > self.max_bytes {
            return Err(EnvError::Io(format!(
                "{}: file exceeds maximum allowed size of {} bytes",
                full.display(),
                self.max_bytes
            )));
        }
        String::from_utf8(buf).map_err(|e| EnvError::Io(format!("{}: {e}", full.display())))
    }
}

/// Read-only frozen environment map with automatic secret redaction in `Debug`.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct EnvMap {
    values: BTreeMap<String, String>,
    #[serde(default)]
    secret_keys: BTreeSet<String>,
}

impl EnvMap {
    pub fn new(values: BTreeMap<String, String>) -> Self {
        let secret_keys = values
            .keys()
            .filter(|k| is_sensitive_key(k))
            .cloned()
            .collect();
        Self {
            values,
            secret_keys,
        }
    }

    pub fn is_secret_key(&self, key: &str) -> bool {
        self.secret_keys.contains(key) || is_sensitive_key(key)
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

    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

impl PartialEq for EnvMap {
    fn eq(&self, other: &Self) -> bool {
        self.values == other.values
    }
}
impl Eq for EnvMap {}

impl fmt::Debug for EnvMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        for (k, v) in &self.values {
            if self.is_secret_key(k) {
                map.entry(k, &"[REDACTED]");
            } else {
                map.entry(k, v);
            }
        }
        map.finish()
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct LoadedEnv {
    pub env: EnvMap,
    pub file_keys: Vec<String>,
    #[serde(default)]
    pub typed: BTreeMap<String, EnvCoercedValue>,
    #[serde(default)]
    pub diagnostics: Vec<EnvParseDiagnostic>,
    #[serde(default)]
    pub sources: BTreeMap<String, EnvValueSource>,
}

impl fmt::Debug for LoadedEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        struct RedactedTyped<'a>(&'a EnvMap, &'a BTreeMap<String, EnvCoercedValue>);
        impl fmt::Debug for RedactedTyped<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let mut m = f.debug_map();
                for (k, v) in self.1 {
                    if self.0.is_secret_key(k) {
                        m.entry(k, &"[REDACTED]");
                    } else {
                        m.entry(k, v);
                    }
                }
                m.finish()
            }
        }
        f.debug_struct("LoadedEnv")
            .field("env", &self.env)
            .field("file_keys", &self.file_keys)
            .field("typed", &RedactedTyped(&self.env, &self.typed))
            .field("diagnostics", &self.diagnostics)
            .field("sources", &self.sources)
            .finish()
    }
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
    if b.contains(&0) {
        return Err(EnvError::Config(format!(
            "{field} must not contain NUL bytes"
        )));
    }
    if b.contains(&b'\\') {
        return Err(EnvError::Config(format!(
            "{field} must not contain backslashes"
        )));
    }
    if raw.starts_with('/') || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':') {
        return Err(EnvError::Config(format!("{field} must be a relative path")));
    }
    if raw.split('/').any(|s| s == "..") {
        return Err(EnvError::Config(format!(
            "{field} must not contain '..' components"
        )));
    }
    Ok(())
}

fn validate_mode(mode: &str) -> Result<(), EnvError> {
    let b = mode.as_bytes();
    if b.iter().any(|&c| matches!(c, 0 | b'/' | b'\\')) || b.windows(2).any(|w| w == b"..") {
        return Err(EnvError::Config(format!(
            "invalid mode {mode:?}: must not contain '/', '\\\\', '..', or NUL bytes"
        )));
    }
    Ok(())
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

fn join_env_path(prefix: &str, path: &str) -> Result<String, EnvError> {
    validate_rel_path(prefix, "env_dir")?;
    validate_rel_path(path, "env_file_path")?;
    Ok(if path.starts_with("./") || prefix == "./" {
        path.to_string()
    } else {
        format!("{prefix}{path}")
    })
}

fn active_mode<'a>(config: &'a EnvConfig, process_env: &'a BTreeMap<String, String>) -> &'a str {
    config
        .mode
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .or_else(|| process_env.get("NODE_ENV").map(String::as_str))
        .unwrap_or("development")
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
            .map(|p| join_env_path(&prefix, p))
            .collect();
    }
    let mode = active_mode(config, process_env);
    validate_mode(mode)?;
    Ok(vec![
        format!("{prefix}.env"),
        format!("{prefix}.env.local"),
        format!("{prefix}.env.{mode}"),
        format!("{prefix}.env.{mode}.local"),
    ])
}

/// Resolves ordered `.env` candidate paths, filtering out unsafe paths/modes.
pub fn resolve_env_files(
    config: &EnvConfig,
    process_env: &BTreeMap<String, String>,
) -> Vec<String> {
    let Ok(prefix) = dir_prefix(config.env_dir.as_deref()) else {
        return Vec::new();
    };
    if !config.env_file_path.is_empty() {
        return config
            .env_file_path
            .iter()
            .map(|p| p.trim())
            .filter(|p| !p.is_empty())
            .filter_map(|p| join_env_path(&prefix, p).ok())
            .collect();
    }
    let mut files = vec![format!("{prefix}.env"), format!("{prefix}.env.local")];
    let mode = active_mode(config, process_env);
    if validate_mode(mode).is_ok() {
        files.push(format!("{prefix}.env.{mode}"));
        files.push(format!("{prefix}.env.{mode}.local"));
    }
    files
}

fn parse_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Validates and coerces `env` against `schema` with provenance, redacting sensitive values.
pub fn validate_env_with_sources(
    env: &mut BTreeMap<String, String>,
    schema: &EnvSchema,
    sources: &HashMap<String, EnvValueSource>,
) -> Result<BTreeMap<String, EnvCoercedValue>, Vec<EnvValidationIssue>> {
    let mut coerced = BTreeMap::new();
    let mut issues = Vec::new();

    for (key, field) in &schema.fields {
        let path = format!("env.{key}");
        let redact = field.secret || is_sensitive_key(key);
        let disp = |raw: &str| {
            if redact {
                "[REDACTED]".to_string()
            } else {
                format!("{raw:?}")
            }
        };

        let (raw_opt, source) = match env.get(key) {
            Some(v) => (Some(v.clone()), sources.get(key).cloned()),
            None => match &field.default {
                Some(def) => {
                    env.insert(key.clone(), def.clone());
                    (Some(def.clone()), Some(EnvValueSource::SchemaDefault))
                }
                None => (None, None),
            },
        };

        let raw = match raw_opt {
            Some(v)
                if v.is_empty()
                    && field.required
                    && !field.allowed_values.iter().any(String::is_empty) =>
            {
                issues.push(EnvValidationIssue {
                    key: key.clone(),
                    path,
                    message: "missing required environment variable".into(),
                    source,
                });
                continue;
            }
            Some(v) => v,
            None => {
                if field.required {
                    issues.push(EnvValidationIssue {
                        key: key.clone(),
                        path,
                        message: "missing required environment variable".into(),
                        source: None,
                    });
                }
                continue;
            }
        };

        if !field.allowed_values.is_empty() && !field.allowed_values.iter().any(|v| v == &raw) {
            let message = if redact {
                "invalid value [REDACTED]: must match one of the allowed values".into()
            } else {
                format!(
                    "invalid value {raw:?}: expected one of [{}]",
                    field.allowed_values.join(", ")
                )
            };
            issues.push(EnvValidationIssue {
                key: key.clone(),
                path,
                message,
                source,
            });
            continue;
        }

        let unit_err = |label: &str, err: ParseUnitError| {
            if redact {
                format!("invalid {label} value [REDACTED]")
            } else {
                format!("invalid {label} value {raw:?}: {err}")
            }
        };
        let parsed = match field.value_type {
            EnvValueType::String => Ok(EnvCoercedValue::String(raw)),
            EnvValueType::Int => raw
                .trim()
                .parse::<i64>()
                .map(EnvCoercedValue::Int)
                .map_err(|_| format!("invalid int value {}", disp(&raw))),
            EnvValueType::Float => match raw.trim().parse::<f64>() {
                Ok(n) if n.is_finite() => Ok(EnvCoercedValue::Float(n)),
                _ => Err(format!("invalid float value {}", disp(&raw))),
            },
            EnvValueType::Bool => parse_bool(&raw)
                .map(EnvCoercedValue::Bool)
                .ok_or_else(|| format!("invalid bool value {}", disp(&raw))),
            EnvValueType::Duration => parse_duration(&raw)
                .map(EnvCoercedValue::Duration)
                .map_err(|e| unit_err("duration", e)),
            EnvValueType::ByteSize => parse_byte_size(&raw)
                .map(|b| EnvCoercedValue::ByteSize(ByteSize(b)))
                .map_err(|e| unit_err("byte_size", e)),
        };

        match parsed {
            Ok(v) => {
                coerced.insert(key.clone(), v);
            }
            Err(message) => issues.push(EnvValidationIssue {
                key: key.clone(),
                path,
                message,
                source,
            }),
        }
    }

    if issues.is_empty() {
        Ok(coerced)
    } else {
        Err(issues)
    }
}

pub fn validate_env(
    env: &mut BTreeMap<String, String>,
    schema: &EnvSchema,
) -> Result<BTreeMap<String, EnvCoercedValue>, Vec<EnvValidationIssue>> {
    validate_env_with_sources(env, schema, &HashMap::new())
}

/// Loads pre-resolved `.env` `files` in priority order, merges beneath `process_env`,
/// and applies prefix and schema rules.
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

    let typed = if let Some(schema) = &config.schema {
        validate_env_with_sources(&mut expanded, schema, &sources).map_err(EnvError::Validation)?
    } else {
        BTreeMap::new()
    };

    let mut retained_sources: BTreeMap<String, EnvValueSource> = sources.into_iter().collect();
    if config.schema.is_some() {
        for k in expanded.keys() {
            retained_sources
                .entry(k.clone())
                .or_insert(EnvValueSource::SchemaDefault);
        }
    }

    let mut env = EnvMap::new(expanded);
    if let Some(schema) = &config.schema {
        for (k, f) in &schema.fields {
            if f.secret {
                env.secret_keys.insert(k.clone());
            }
        }
    }

    Ok(LoadedEnv {
        env,
        file_keys,
        typed,
        diagnostics,
        sources: retained_sources,
    })
}

/// Loads `.env` files in priority order, merges beneath `process_env`, and applies prefix/schema rules.
pub fn load_env_with_config(
    reader: &dyn FileReader,
    process_env: &BTreeMap<String, String>,
    config: &EnvConfig,
) -> Result<LoadedEnv, EnvError> {
    let explicit = !config.env_file_path.is_empty();
    let files = try_resolve_env_files(config, process_env)?;
    load_env_from_files(reader, process_env, &files, explicit, config)
}

pub fn load_env_with_reader(
    reader: &dyn FileReader,
    process_env: &BTreeMap<String, String>,
) -> Result<LoadedEnv, EnvError> {
    load_env_with_config(reader, process_env, &EnvConfig::default())
}

#[cfg(not(target_arch = "wasm32"))]
pub fn load_env(base_dir: impl Into<std::path::PathBuf>) -> Result<LoadedEnv, EnvError> {
    let reader = FsFileReader::new(base_dir);
    let process_env: BTreeMap<String, String> = std::env::vars().collect();
    load_env_with_reader(&reader, &process_env)
}
