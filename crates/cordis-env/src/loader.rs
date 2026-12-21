use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::parser::{EnvParseDiagnostic, expand_env, parse_dotenv_with_diagnostics};
use crate::units::{ByteSize, parse_byte_size, parse_duration};

/// Supported value types for schema-validated environment variables.
///
/// `postcard` wire discriminants (0-based): `0=String`, `1=Int`, `2=Float`, `3=Bool`,
/// `4=Duration`, `5=ByteSize`. Appending new variants preserves existing discriminants.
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

impl fmt::Display for EnvValueType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::String => f.write_str("string"),
            Self::Int => f.write_str("int"),
            Self::Float => f.write_str("float"),
            Self::Bool => f.write_str("bool"),
            Self::Duration => f.write_str("duration"),
            Self::ByteSize => f.write_str("byte_size"),
        }
    }
}

/// Coerced typed value produced by validating an environment variable against [`EnvSchema`].
///
/// `postcard` wire discriminants (0-based): `0=String`, `1=Int`, `2=Float`, `3=Bool`,
/// `4=Duration` (`(secs: u64, nanos: u32)`), `5=ByteSize` (compact varint `u64`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum EnvCoercedValue {
    String(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Duration(Duration),
    ByteSize(ByteSize),
}

/// Validation and coercion rules for a single environment variable.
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
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub example: Option<String>,
}

/// Serializable schema describing expected environment variables, types, defaults, and enum constraints.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvSchema {
    pub fields: BTreeMap<String, EnvFieldSchema>,
}

impl EnvSchema {
    /// Renders a deterministic, secret-safe `.env.example` template from this schema.
    ///
    /// Fields are emitted in deterministic [`BTreeMap`] key order with `#` comment lines
    /// containing any sanitized `description`, the expected [`EnvValueType`], required/optional
    /// status, and `allowed_values` when non-empty. Sensitive fields (`field.secret` or
    /// [`is_sensitive_key`]) never emit `default` or `example` values.
    pub fn render_dotenv_example(&self) -> String {
        if self.fields.is_empty() {
            return String::new();
        }

        let mut out = String::new();
        for (idx, (key, field)) in self.fields.iter().enumerate() {
            if idx > 0 {
                out.push('\n');
            }

            if let Some(description) = &field.description
                && !description.trim().is_empty()
            {
                write_comment_lines(&mut out, description);
            }

            let is_secret = field.secret || is_sensitive_key(key);
            let requirement = if field.required {
                "required"
            } else {
                "optional"
            };

            out.push_str("# Type: ");
            out.push_str(&field.value_type.to_string());
            out.push_str(" (");
            out.push_str(requirement);
            if is_secret {
                out.push_str(", secret");
            }
            out.push(')');

            if !field.allowed_values.is_empty() {
                out.push_str(" | Allowed: ");
                for (val_idx, allowed) in field.allowed_values.iter().enumerate() {
                    if val_idx > 0 {
                        out.push_str(", ");
                    }
                    push_sanitized_inline_comment(&mut out, allowed);
                }
            }
            out.push('\n');

            out.push_str(key);
            out.push('=');
            if !is_secret {
                let raw_value = field
                    .example
                    .as_deref()
                    .or(field.default.as_deref())
                    .unwrap_or("");
                write_dotenv_value(&mut out, raw_value);
            }
            out.push('\n');
        }

        out
    }
}

/// Writes `text` as `#`-prefixed comment lines, splitting on `\r\n`, `\n`, and bare `\r`
/// so multiline descriptions can never inject `KEY=VALUE` lines into `.env.example`.
fn write_comment_lines(out: &mut String, text: &str) {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut start = 0;
    let mut i = 0;

    while i < len {
        if bytes[i] == b'\n' || bytes[i] == b'\r' {
            let line = &text[start..i];
            if line.is_empty() {
                out.push_str("#\n");
            } else {
                out.push_str("# ");
                out.push_str(line);
                out.push('\n');
            }
            if bytes[i] == b'\r' && i + 1 < len && bytes[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
            start = i;
        } else {
            i += 1;
        }
    }

    if start < len {
        let line = &text[start..len];
        out.push_str("# ");
        out.push_str(line);
        out.push('\n');
    }
}

fn push_sanitized_inline_comment(out: &mut String, text: &str) {
    for ch in text.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
}

fn needs_dotenv_quoting(value: &str) -> bool {
    value.chars().any(|ch| {
        ch.is_whitespace() || ch.is_control() || matches!(ch, '#' | '"' | '\'' | '`' | '\\')
    })
}

fn write_dotenv_value(out: &mut String, value: &str) {
    if value.is_empty() {
        return;
    }
    if !needs_dotenv_quoting(value) {
        out.push_str(value);
        return;
    }
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
}

/// Provenance describing where an environment variable's winning value originated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvValueSource {
    /// Loaded from a `.env` file at a 1-based line number.
    File { file: String, line: usize },
    /// Provided by the process environment (`process_env`).
    ProcessEnv,
    /// Filled from a schema field default value.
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

/// Single validation error for a specific environment key and config path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvValidationIssue {
    pub key: String,
    pub path: String,
    pub message: String,
    #[serde(default)]
    pub source: Option<EnvValueSource>,
}

/// Configuration for the Cordis environment loader.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvConfig {
    /// Also assign variables loaded from `.env` files to the process environment while active.
    #[serde(default)]
    pub populate: bool,
    /// Active environment mode (defaults to `process_env["NODE_ENV"]` or `"development"`).
    #[serde(default)]
    pub mode: Option<String>,
    /// Directory from which to load `.env` cascade files.
    #[serde(default)]
    pub env_dir: Option<String>,
    /// Explicit `.env` file path(s) to load instead of the default 4-file cascade.
    #[serde(default)]
    pub env_file_path: Vec<String>,
    /// Optional schema for startup validation, defaults, allowed enum values, and type coercion.
    #[serde(default)]
    pub schema: Option<EnvSchema>,
    /// Optional list of allowed key prefixes (e.g. `["PUBLIC_", "VITE_"]`) to expose.
    /// Empty prefix strings are ignored so `""` cannot bypass filtering.
    #[serde(default)]
    pub env_prefix: Vec<String>,
}

/// Error returned while reading or validating `.env` files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvError {
    /// File does not exist; skipped during default `.env` cascade loading, or returned when an
    /// explicit `env_file_path` entry is missing.
    NotFound(String),
    /// Access to the file was denied.
    PermissionDenied(String),
    /// Any other I/O error.
    Io(String),
    /// Aggregated startup schema validation errors.
    Validation(Vec<EnvValidationIssue>),
    /// Typed configuration deserialization failure.
    Config(String),
}

impl fmt::Display for EnvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(path) => write!(f, "file not found: {path}"),
            Self::PermissionDenied(msg) => write!(f, "permission denied: {msg}"),
            Self::Io(msg) => write!(f, "io error: {msg}"),
            Self::Validation(issues) => {
                write!(f, "environment validation failed:")?;
                for issue in issues {
                    match &issue.source {
                        Some(source) => write!(
                            f,
                            "\n  - {} ({}) [{}]: {}",
                            issue.key, issue.path, source, issue.message
                        )?,
                        None => {
                            write!(f, "\n  - {} ({}): {}", issue.key, issue.path, issue.message)?
                        }
                    }
                }
                Ok(())
            }
            Self::Config(msg) => write!(f, "invalid configuration: {msg}"),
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

/// Wrapper for sensitive string values that redacts `Debug` and `Display` output as `[REDACTED]`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    /// Wraps a secret string value.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Exposes the underlying secret string slice.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

fn serialize_sorted_secret_keys<S>(keys: &HashSet<String>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    let mut sorted: Vec<&str> = keys.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    serializer.collect_seq(sorted)
}

fn deserialize_secret_keys<'de, D>(deserializer: D) -> Result<HashSet<String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct SecretKeysVisitor;

    impl<'de> serde::de::Visitor<'de> for SecretKeysVisitor {
        type Value = HashSet<String>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a sequence of secret key names")
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            let mut keys = HashSet::with_capacity(seq.size_hint().unwrap_or(0).min(1024));
            while let Some(key) = seq.next_element::<String>()? {
                keys.insert(key);
            }
            Ok(keys)
        }
    }

    deserializer.deserialize_seq(SecretKeysVisitor)
}

/// Read-only frozen environment map produced by [`load_env_with_reader`].
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct EnvMap {
    values: BTreeMap<String, String>,
    #[serde(
        default,
        serialize_with = "serialize_sorted_secret_keys",
        deserialize_with = "deserialize_secret_keys"
    )]
    secret_keys: HashSet<String>,
}

impl EnvMap {
    pub fn new(values: BTreeMap<String, String>) -> Self {
        let secret_keys = values
            .keys()
            .filter(|key| is_sensitive_key(key))
            .cloned()
            .collect();
        Self {
            values,
            secret_keys,
        }
    }

    /// Returns `true` if `key` is tracked as a secret key or matches sensitive-key heuristics.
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

    /// Encodes the environment map using compact `postcard` binary serialization.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Decodes an [`EnvMap`] from `postcard` binary bytes.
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
        for (key, value) in &self.values {
            if self.is_secret_key(key) {
                map.entry(key, &"[REDACTED]");
            } else {
                map.entry(key, value);
            }
        }
        map.finish()
    }
}

impl AsRef<EnvMap> for EnvMap {
    fn as_ref(&self) -> &EnvMap {
        self
    }
}

/// Result of loading `.env` files, separating the final merged map from the keys
/// that originated from `.env` files (used by `populate`) and any schema-coerced values.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct LoadedEnv {
    /// Final read-only environment map (process env + expanded `.env` files + schema defaults).
    pub env: EnvMap,
    /// Keys that were defined in one or more loaded `.env` files.
    pub file_keys: Vec<String>,
    /// Schema-validated and coerced values keyed by variable name.
    #[serde(default)]
    pub typed: BTreeMap<String, EnvCoercedValue>,
    /// Structured parse diagnostics collected while reading `.env` files.
    #[serde(default)]
    pub diagnostics: Vec<EnvParseDiagnostic>,
    /// Winning provenance source (`file:line`, `process_env`, or `schema default`) keyed by variable name.
    #[serde(default)]
    pub sources: BTreeMap<String, EnvValueSource>,
}

struct RedactedTypedMap<'a> {
    env: &'a EnvMap,
    typed: &'a BTreeMap<String, EnvCoercedValue>,
}

impl fmt::Debug for RedactedTypedMap<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        for (key, value) in self.typed {
            if self.env.is_secret_key(key) {
                map.entry(key, &"[REDACTED]");
            } else {
                map.entry(key, value);
            }
        }
        map.finish()
    }
}

impl fmt::Debug for LoadedEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadedEnv")
            .field("env", &self.env)
            .field("file_keys", &self.file_keys)
            .field(
                "typed",
                &RedactedTypedMap {
                    env: &self.env,
                    typed: &self.typed,
                },
            )
            .field("diagnostics", &self.diagnostics)
            .field("sources", &self.sources)
            .finish()
    }
}

impl AsRef<EnvMap> for LoadedEnv {
    fn as_ref(&self) -> &EnvMap {
        &self.env
    }
}

/// Returns true if an environment variable key looks sensitive and should have its value redacted.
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
    MARKERS.iter().any(|marker| upper.contains(marker))
}

fn format_dir_prefix(env_dir: Option<&str>) -> String {
    let Some(raw) = env_dir else {
        return "./".to_string();
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == "./" {
        return "./".to_string();
    }
    let without_trailing = trimmed.trim_end_matches(['/', '\\']);
    if without_trailing.is_empty() {
        return "/".to_string();
    }
    format!("{without_trailing}/")
}

fn join_env_path(prefix: &str, file_path: &str) -> String {
    if file_path.starts_with('/')
        || file_path.starts_with("./")
        || file_path.starts_with("../")
        || prefix == "./"
    {
        file_path.to_string()
    } else {
        format!("{prefix}{file_path}")
    }
}

/// Resolves the ordered list of candidate `.env` file paths (low to high priority)
/// according to `config` (`mode`, `env_dir`, `env_file_path`) and `process_env`.
pub fn resolve_env_files(
    config: &EnvConfig,
    process_env: &BTreeMap<String, String>,
) -> Vec<String> {
    let prefix = format_dir_prefix(config.env_dir.as_deref());

    if !config.env_file_path.is_empty() {
        return config
            .env_file_path
            .iter()
            .filter(|p| !p.trim().is_empty())
            .map(|p| join_env_path(&prefix, p.trim()))
            .collect();
    }

    let mode = config
        .mode
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .or_else(|| process_env.get("NODE_ENV").map(String::as_str))
        .unwrap_or("development");

    vec![
        format!("{prefix}.env"),
        format!("{prefix}.env.local"),
        format!("{prefix}.env.{mode}"),
        format!("{prefix}.env.{mode}.local"),
    ]
}

pub(crate) fn parse_bool(raw: &str) -> Option<bool> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("true")
        || trimmed == "1"
        || trimmed.eq_ignore_ascii_case("yes")
        || trimmed.eq_ignore_ascii_case("on")
    {
        Some(true)
    } else if trimmed.eq_ignore_ascii_case("false")
        || trimmed == "0"
        || trimmed.eq_ignore_ascii_case("no")
        || trimmed.eq_ignore_ascii_case("off")
    {
        Some(false)
    } else {
        None
    }
}

fn format_display_value(raw: &str, redact: bool) -> String {
    if redact {
        "[REDACTED]".to_string()
    } else {
        format!("{raw:?}")
    }
}

/// Compact O(1) first-byte dispatch table for fast `env_prefix` filtering.
struct PrefixMatcher<'a> {
    prefixes: Vec<&'a [u8]>,
    offsets: [(usize, usize); 256],
}

impl<'a> PrefixMatcher<'a> {
    fn new(raw_prefixes: &'a [String]) -> Self {
        let mut prefixes: Vec<&'a [u8]> = raw_prefixes
            .iter()
            .map(String::as_bytes)
            .filter(|p| !p.is_empty())
            .collect();
        prefixes.sort_unstable();
        prefixes.dedup();

        let mut offsets = [(0usize, 0usize); 256];
        let mut idx = 0;
        while idx < prefixes.len() {
            let first = prefixes[idx][0] as usize;
            let start = idx;
            while idx < prefixes.len() && prefixes[idx][0] as usize == first {
                idx += 1;
            }
            offsets[first] = (start, idx);
        }

        Self { prefixes, offsets }
    }

    #[inline]
    fn matches(&self, key: &str) -> bool {
        let bytes = key.as_bytes();
        let Some(&first) = bytes.first() else {
            return false;
        };
        let (start, end) = self.offsets[first as usize];
        if start == end {
            return false;
        }
        self.prefixes[start..end]
            .iter()
            .any(|prefix| bytes.starts_with(prefix))
    }
}

/// Validates and coerces environment variables against `schema`, applying defaults for missing keys
/// and attaching [`EnvValueSource`] provenance to any validation issues.
///
/// Aggregates all validation errors into a single `Err(Vec<EnvValidationIssue>)` and redacts
/// secret/sensitive values in all error messages.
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

        let (raw_opt, source) = match env.get(key) {
            Some(v) => (Some(v.clone()), sources.get(key).cloned()),
            None => {
                if let Some(default_val) = &field.default {
                    env.insert(key.clone(), default_val.clone());
                    (
                        Some(default_val.clone()),
                        Some(EnvValueSource::SchemaDefault),
                    )
                } else {
                    (None, None)
                }
            }
        };

        let raw = match raw_opt {
            Some(v)
                if v.is_empty()
                    && field.required
                    && !field
                        .allowed_values
                        .iter()
                        .any(|allowed| allowed.is_empty()) =>
            {
                issues.push(EnvValidationIssue {
                    key: key.clone(),
                    path,
                    message: "missing required environment variable".to_string(),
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
                        message: "missing required environment variable".to_string(),
                        source: None,
                    });
                }
                continue;
            }
        };

        if !field.allowed_values.is_empty() && !field.allowed_values.iter().any(|v| v == &raw) {
            let message = if redact {
                "invalid value [REDACTED]: must match one of the allowed values".to_string()
            } else {
                format!(
                    "invalid value {}: expected one of [{}]",
                    format_display_value(&raw, false),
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

        let value = match field.value_type {
            EnvValueType::String => Ok(EnvCoercedValue::String(raw)),
            EnvValueType::Int => raw
                .trim()
                .parse::<i64>()
                .map(EnvCoercedValue::Int)
                .map_err(|_| format!("invalid int value {}", format_display_value(&raw, redact))),
            EnvValueType::Float => match raw.trim().parse::<f64>() {
                Ok(n) if n.is_finite() => Ok(EnvCoercedValue::Float(n)),
                _ => Err(format!(
                    "invalid float value {}",
                    format_display_value(&raw, redact)
                )),
            },
            EnvValueType::Bool => parse_bool(&raw).map(EnvCoercedValue::Bool).ok_or_else(|| {
                format!("invalid bool value {}", format_display_value(&raw, redact))
            }),
            EnvValueType::Duration => parse_duration(&raw)
                .map(EnvCoercedValue::Duration)
                .map_err(|err| err.format_validation_error("duration", &raw, redact)),
            EnvValueType::ByteSize => parse_byte_size(&raw)
                .map(|bytes| EnvCoercedValue::ByteSize(ByteSize(bytes)))
                .map_err(|err| err.format_validation_error("byte_size", &raw, redact)),
        };

        match value {
            Ok(v) => {
                coerced.insert(key.clone(), v);
            }
            Err(message) => {
                issues.push(EnvValidationIssue {
                    key: key.clone(),
                    path,
                    message,
                    source,
                });
            }
        }
    }

    if issues.is_empty() {
        Ok(coerced)
    } else {
        Err(issues)
    }
}

/// Validates and coerces environment variables against `schema`, applying defaults for missing keys.
///
/// Aggregates all validation errors into a single `Err(Vec<EnvValidationIssue>)` and redacts
/// secret/sensitive values in all error messages.
pub fn validate_env(
    env: &mut BTreeMap<String, String>,
    schema: &EnvSchema,
) -> Result<BTreeMap<String, EnvCoercedValue>, Vec<EnvValidationIssue>> {
    let empty = HashMap::new();
    validate_env_with_sources(env, schema, &empty)
}

/// Loads `.env` files in priority order using `reader`, merges them with `process_env`,
/// and applies optional prefix filtering, schema validation, and type coercion from `config`.
///
/// Missing files (`EnvError::NotFound`) are skipped for the default cascade, but returned as
/// errors when explicit `env_file_path` entries are configured. Any other error aborts loading.
pub fn load_env_with_config(
    reader: &dyn FileReader,
    process_env: &BTreeMap<String, String>,
    config: &EnvConfig,
) -> Result<LoadedEnv, EnvError> {
    let explicit_files = !config.env_file_path.is_empty();
    let files = resolve_env_files(config, process_env);
    if explicit_files && files.is_empty() {
        return Err(EnvError::Config(
            "env_file_path must contain at least one non-empty file path".to_string(),
        ));
    }

    let mut merged_entries: Vec<(String, String)> = Vec::new();
    let mut entry_indices: HashMap<String, usize> = HashMap::new();
    let mut sources: HashMap<String, EnvValueSource> = HashMap::new();
    let mut diagnostics: Vec<EnvParseDiagnostic> = Vec::new();

    for file in &files {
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
                    if let Some(&idx) = entry_indices.get(&entry.key) {
                        merged_entries[idx].1 = entry.value;
                    } else {
                        let idx = merged_entries.len();
                        entry_indices.insert(entry.key.clone(), idx);
                        merged_entries.push((entry.key, entry.value));
                    }
                }
            }
            Err(EnvError::NotFound(_)) if !explicit_files => continue,
            Err(err) => return Err(err),
        }
    }

    for key in process_env.keys() {
        sources.insert(key.clone(), EnvValueSource::ProcessEnv);
    }

    let mut file_keys: Vec<String> = merged_entries.iter().map(|(k, _)| k.clone()).collect();
    let mut expanded = expand_env(&merged_entries, process_env);

    if !config.env_prefix.is_empty() {
        let matcher = PrefixMatcher::new(&config.env_prefix);
        expanded.retain(|k, _| matcher.matches(k));
        file_keys.retain(|k| matcher.matches(k));
        sources.retain(|k, _| matcher.matches(k));
    }

    let typed = if let Some(schema) = &config.schema {
        validate_env_with_sources(&mut expanded, schema, &sources).map_err(EnvError::Validation)?
    } else {
        BTreeMap::new()
    };

    let mut retained_sources: BTreeMap<String, EnvValueSource> = sources.into_iter().collect();
    if config.schema.is_some() {
        for key in expanded.keys() {
            retained_sources
                .entry(key.clone())
                .or_insert(EnvValueSource::SchemaDefault);
        }
    }

    let mut env = EnvMap::new(expanded);
    if let Some(schema) = &config.schema {
        for (key, field) in &schema.fields {
            if field.secret {
                env.secret_keys.insert(key.clone());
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

/// Loads `.env` files in priority order using `reader` and merges them with `process_env`
/// using default [`EnvConfig`] settings.
pub fn load_env_with_reader(
    reader: &dyn FileReader,
    process_env: &BTreeMap<String, String>,
) -> Result<LoadedEnv, EnvError> {
    load_env_with_config(reader, process_env, &EnvConfig::default())
}

/// Convenience wrapper that loads `.env` files from a base directory on native targets
/// using `std::env::vars()` as the process environment.
#[cfg(not(target_arch = "wasm32"))]
pub fn load_env(base_dir: impl Into<std::path::PathBuf>) -> Result<LoadedEnv, EnvError> {
    let reader = FsFileReader::new(base_dir);
    let process_env: BTreeMap<String, String> = std::env::vars().collect();
    load_env_with_reader(&reader, &process_env)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_dotenv_with_diagnostics;

    #[test]
    fn render_dotenv_example_empty_schema_returns_empty_string() {
        let schema = EnvSchema::default();
        assert_eq!(schema.render_dotenv_example(), "");
    }

    #[test]
    fn render_dotenv_example_deterministic_order_descriptions_and_metadata() {
        let schema = EnvSchema {
            fields: BTreeMap::from([
                (
                    "PORT".into(),
                    EnvFieldSchema {
                        value_type: EnvValueType::Int,
                        required: true,
                        default: Some("8080".into()),
                        description: Some("HTTP server listen port".into()),
                        ..Default::default()
                    },
                ),
                (
                    "APP_ENV".into(),
                    EnvFieldSchema {
                        value_type: EnvValueType::String,
                        required: false,
                        default: Some("development".into()),
                        allowed_values: vec![
                            "development".into(),
                            "staging".into(),
                            "production".into(),
                        ],
                        description: Some("Runtime deployment environment".into()),
                        ..Default::default()
                    },
                ),
                (
                    "MAX_UPLOAD".into(),
                    EnvFieldSchema {
                        value_type: EnvValueType::ByteSize,
                        required: false,
                        example: Some("16MiB".into()),
                        ..Default::default()
                    },
                ),
            ]),
        };

        let rendered = schema.render_dotenv_example();
        let expected = concat!(
            "# Runtime deployment environment\n",
            "# Type: string (optional) | Allowed: development, staging, production\n",
            "APP_ENV=development\n",
            "\n",
            "# Type: byte_size (optional)\n",
            "MAX_UPLOAD=16MiB\n",
            "\n",
            "# HTTP server listen port\n",
            "# Type: int (required)\n",
            "PORT=8080\n",
        );
        assert_eq!(rendered, expected);

        let parsed = parse_dotenv_with_diagnostics(&rendered, Some(".env.example"));
        assert!(parsed.diagnostics.is_empty());
        assert_eq!(
            parsed
                .entries
                .into_iter()
                .map(|e| (e.key, e.value))
                .collect::<Vec<_>>(),
            vec![
                ("APP_ENV".into(), "development".into()),
                ("MAX_UPLOAD".into(), "16MiB".into()),
                ("PORT".into(), "8080".into()),
            ]
        );
    }

    #[test]
    fn render_dotenv_example_sanitizes_multiline_descriptions() {
        let schema = EnvSchema {
            fields: BTreeMap::from([(
                "HOST".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::String,
                    required: true,
                    default: Some("127.0.0.1".into()),
                    description: Some(
                        "Primary bind address\nINJECTED_LF=evil\r\nINJECTED_CRLF=evil\rINJECTED_CR=evil\n\nSecond paragraph"
                            .into(),
                    ),
                    ..Default::default()
                },
            )]),
        };

        let rendered = schema.render_dotenv_example();
        let expected = concat!(
            "# Primary bind address\n",
            "# INJECTED_LF=evil\n",
            "# INJECTED_CRLF=evil\n",
            "# INJECTED_CR=evil\n",
            "#\n",
            "# Second paragraph\n",
            "# Type: string (required)\n",
            "HOST=127.0.0.1\n",
        );
        assert_eq!(rendered, expected);

        let parsed = parse_dotenv_with_diagnostics(&rendered, Some(".env.example"));
        assert!(parsed.diagnostics.is_empty());
        assert_eq!(parsed.entries.len(), 1);
        assert_eq!(parsed.entries[0].key, "HOST");
        assert_eq!(parsed.entries[0].value, "127.0.0.1");
    }

    #[test]
    fn render_dotenv_example_redacts_secret_and_sensitive_keys() {
        let schema = EnvSchema {
            fields: BTreeMap::from([
                (
                    "API_TOKEN".into(),
                    EnvFieldSchema {
                        value_type: EnvValueType::String,
                        required: true,
                        default: Some("super-secret-default-token".into()),
                        example: Some("super-secret-example-token".into()),
                        secret: false,
                        description: Some("Bearer token for upstream API".into()),
                        ..Default::default()
                    },
                ),
                (
                    "CUSTOM_PIN".into(),
                    EnvFieldSchema {
                        value_type: EnvValueType::Int,
                        required: true,
                        default: Some("987654".into()),
                        example: Some("123456".into()),
                        secret: true,
                        description: Some("Hardware security PIN".into()),
                        ..Default::default()
                    },
                ),
                (
                    "DATABASE_PASSWORD".into(),
                    EnvFieldSchema {
                        value_type: EnvValueType::String,
                        required: true,
                        default: Some("hunter2".into()),
                        ..Default::default()
                    },
                ),
            ]),
        };

        let rendered = schema.render_dotenv_example();
        assert!(!rendered.contains("super-secret-default-token"));
        assert!(!rendered.contains("super-secret-example-token"));
        assert!(!rendered.contains("987654"));
        assert!(!rendered.contains("123456"));
        assert!(!rendered.contains("hunter2"));

        let expected = concat!(
            "# Bearer token for upstream API\n",
            "# Type: string (required, secret)\n",
            "API_TOKEN=\n",
            "\n",
            "# Hardware security PIN\n",
            "# Type: int (required, secret)\n",
            "CUSTOM_PIN=\n",
            "\n",
            "# Type: string (required, secret)\n",
            "DATABASE_PASSWORD=\n",
        );
        assert_eq!(rendered, expected);
    }

    #[test]
    fn render_dotenv_example_prefers_example_over_default_and_handles_empty() {
        let schema = EnvSchema {
            fields: BTreeMap::from([
                (
                    "A_EXAMPLE_WINS".into(),
                    EnvFieldSchema {
                        default: Some("default-val".into()),
                        example: Some("example-val".into()),
                        ..Default::default()
                    },
                ),
                (
                    "B_DEFAULT_FALLBACK".into(),
                    EnvFieldSchema {
                        default: Some("default-only".into()),
                        example: None,
                        ..Default::default()
                    },
                ),
                ("C_EMPTY".into(), EnvFieldSchema::default()),
            ]),
        };

        let rendered = schema.render_dotenv_example();
        assert!(rendered.contains("A_EXAMPLE_WINS=example-val\n"));
        assert!(rendered.contains("B_DEFAULT_FALLBACK=default-only\n"));
        assert!(rendered.contains("C_EMPTY=\n"));
    }

    #[test]
    fn render_dotenv_example_quotes_special_values_and_round_trips() {
        let schema = EnvSchema {
            fields: BTreeMap::from([
                (
                    "GREETING".into(),
                    EnvFieldSchema {
                        example: Some("hello world".into()),
                        ..Default::default()
                    },
                ),
                (
                    "HASH_VAL".into(),
                    EnvFieldSchema {
                        example: Some("value # with comment".into()),
                        ..Default::default()
                    },
                ),
                (
                    "QUOTED_VAL".into(),
                    EnvFieldSchema {
                        example: Some("say \"hi\" and 'bye' \\ path".into()),
                        ..Default::default()
                    },
                ),
                (
                    "MULTILINE_VAL".into(),
                    EnvFieldSchema {
                        example: Some("line1\nline2\tindented\rnext".into()),
                        ..Default::default()
                    },
                ),
                (
                    "PLAIN_URL".into(),
                    EnvFieldSchema {
                        example: Some("https://example.com:8443/api/v1".into()),
                        ..Default::default()
                    },
                ),
            ]),
        };

        let rendered = schema.render_dotenv_example();
        assert!(rendered.contains("GREETING=\"hello world\"\n"));
        assert!(rendered.contains("HASH_VAL=\"value # with comment\"\n"));
        assert!(rendered.contains("QUOTED_VAL=\"say \\\"hi\\\" and 'bye' \\\\ path\"\n"));
        assert!(rendered.contains("MULTILINE_VAL=\"line1\\nline2\\tindented\\rnext\"\n"));
        assert!(rendered.contains("PLAIN_URL=https://example.com:8443/api/v1\n"));

        let parsed = parse_dotenv_with_diagnostics(&rendered, Some(".env.example"));
        assert!(parsed.diagnostics.is_empty());
        let map: BTreeMap<String, String> = parsed
            .entries
            .into_iter()
            .map(|e| (e.key, e.value))
            .collect();
        assert_eq!(map.get("GREETING").map(String::as_str), Some("hello world"));
        assert_eq!(
            map.get("HASH_VAL").map(String::as_str),
            Some("value # with comment")
        );
        assert_eq!(
            map.get("QUOTED_VAL").map(String::as_str),
            Some("say \"hi\" and 'bye' \\ path")
        );
        assert_eq!(
            map.get("MULTILINE_VAL").map(String::as_str),
            Some("line1\nline2\tindented\rnext")
        );
        assert_eq!(
            map.get("PLAIN_URL").map(String::as_str),
            Some("https://example.com:8443/api/v1")
        );
    }

    #[test]
    fn env_field_schema_postcard_round_trip_with_description_and_example() {
        let schema = EnvSchema {
            fields: BTreeMap::from([(
                "TIMEOUT".into(),
                EnvFieldSchema {
                    value_type: EnvValueType::Duration,
                    required: true,
                    default: Some("30s".into()),
                    allowed_values: vec!["10s".into(), "30s".into()],
                    secret: false,
                    description: Some("Request timeout duration".into()),
                    example: Some("10s".into()),
                },
            )]),
        };

        let bytes = postcard::to_allocvec(&schema).unwrap();
        let decoded: EnvSchema = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, schema);
    }
}
