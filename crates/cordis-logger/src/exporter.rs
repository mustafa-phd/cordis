use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::level::{LogLevelFilter, MAX_NUMERIC_LOG_LEVEL, parse_log_level};
use crate::redact::{CompiledRedact, RedactConfig};
use crate::value::{LogError, LogValue, Message};

/// Output format mode for log exporters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    /// Human-readable console text (default).
    #[default]
    Pretty,
    /// Single-line NDJSON for external stdout log collectors.
    Json,
    /// Compact binary `postcard` records for internal and WASM consumers.
    Postcard,
}

impl OutputFormat {
    /// Parses a log output format name (`pretty`, `json`, or `postcard`, case-insensitive ASCII).
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("pretty") {
            Some(Self::Pretty)
        } else if trimmed.eq_ignore_ascii_case("json") {
            Some(Self::Json)
        } else if trimmed.eq_ignore_ascii_case("postcard") {
            Some(Self::Postcard)
        } else {
            None
        }
    }

    /// Returns the canonical lowercase name for this output format.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pretty => "pretty",
            Self::Json => "json",
            Self::Postcard => "postcard",
        }
    }
}

/// Encoded log record returned by [`crate::Logger::encode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodedRecord {
    Text(String),
    Binary(Vec<u8>),
}

/// Custom placeholder formatter callback.
pub type FormatterFn =
    Arc<dyn Fn(&LogValue, &ExporterConfig, &Message) -> Result<String, String> + Send + Sync>;

struct LevelEntry(u8);

impl<'de> serde::Deserialize<'de> for LevelEntry {
    fn deserialize<D2>(deserializer: D2) -> Result<Self, D2::Error>
    where
        D2: serde::Deserializer<'de>,
    {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = LevelEntry;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(
                    "a numeric log level (0-253) or level name (off, error, warn, info, debug)",
                )
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                u8::try_from(v)
                    .ok()
                    .filter(|&level| level <= MAX_NUMERIC_LOG_LEVEL)
                    .map(LevelEntry)
                    .ok_or_else(|| {
                        E::custom(format!(
                            "log level out of range (0-{MAX_NUMERIC_LOG_LEVEL}): {v}"
                        ))
                    })
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                u8::try_from(v)
                    .ok()
                    .filter(|&level| level <= MAX_NUMERIC_LOG_LEVEL)
                    .map(LevelEntry)
                    .ok_or_else(|| {
                        E::custom(format!(
                            "log level out of range (0-{MAX_NUMERIC_LOG_LEVEL}): {v}"
                        ))
                    })
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                parse_log_level(v)
                    .map(LevelEntry)
                    .ok_or_else(|| E::custom(format!("invalid log level: {v:?}")))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

fn deserialize_levels<'de, D>(deserializer: D) -> Result<Option<BTreeMap<String, u8>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    if !deserializer.is_human_readable() {
        return Option::<BTreeMap<String, u8>>::deserialize(deserializer);
    }

    let opt = Option::<BTreeMap<String, LevelEntry>>::deserialize(deserializer)?;
    Ok(opt.map(|m| m.into_iter().map(|(k, v)| (k, v.0)).collect()))
}

fn deserialize_optional_level<'de, D>(deserializer: D) -> Result<Option<u8>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    if !deserializer.is_human_readable() {
        return Option::<u8>::deserialize(deserializer);
    }

    let opt = Option::<LevelEntry>::deserialize(deserializer)?;
    Ok(opt.map(|entry| entry.0))
}

/// Declarative per-exporter burst sampling policy modeled on Uber Zap's
/// `NewSamplerWithOptions`.
///
/// Within each `tick_ms` time window, for each `(logger_name, level)` bucket,
/// the first `initial` events are emitted, and after that 1 of every
/// `thereafter` events is emitted (if `thereafter == 0`, all subsequent events
/// in the window are dropped).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SamplingPolicy {
    /// Sampling window duration in milliseconds. A value of `0` disables sampling.
    pub tick_ms: u64,
    /// Number of events emitted unconditionally per `(logger_name, level)` bucket per window.
    pub initial: u64,
    /// After `initial` events in a window, emit every `thereafter`-th event (`0` drops all subsequent events).
    pub thereafter: u64,
    /// Optional minimum severity level subject to sampling.
    /// Events strictly more severe than `min_level` (`level < min_level`, where `Error = 0 < Warn = 1 < Info = 2 < Debug = 3`)
    /// always bypass sampling.
    /// Accepts numeric integers or string level names (`error`, `warn`, `info`, `debug`) in human-readable formats.
    #[serde(default, deserialize_with = "deserialize_optional_level")]
    pub min_level: Option<u8>,
}

impl SamplingPolicy {
    /// Creates a new sampling policy with the given window duration, initial burst allowance,
    /// and steady-state sampling interval.
    pub const fn new(tick_ms: u64, initial: u64, thereafter: u64) -> Self {
        Self {
            tick_ms,
            initial,
            thereafter,
            min_level: None,
        }
    }

    /// Sets the minimum severity level subject to sampling. Events strictly more severe
    /// (`level < min_level`) bypass sampling.
    pub fn with_min_level(mut self, level: impl Into<u8>) -> Self {
        self.min_level = Some(level.into());
        self
    }

    /// Sets the minimum severity level by name (`error`, `warn`, `info`, `debug`) or numeric string.
    pub fn with_min_level_name(self, level: &str) -> Result<Self, String> {
        let parsed =
            parse_log_level(level).ok_or_else(|| format!("invalid log level: {level:?}"))?;
        Ok(self.with_min_level(parsed))
    }
}

/// Serializable configuration subset for an exporter.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExporterMeta {
    /// Color depth (`None` or `Some(0)` to disable, `Some(1)` for 16-color, `Some(2+)` for 256-color).
    pub colors: Option<u8>,
    /// Maximum characters per formatted line before truncation (default `10240`).
    pub max_length: Option<usize>,
    /// Per-logger severity thresholds, with `"default"` as the fallback key.
    /// Accepts numeric integers or string level names (`error`, `warn`, `info`, `debug`) in human-readable formats.
    #[serde(default, deserialize_with = "deserialize_levels")]
    pub levels: Option<BTreeMap<String, u8>>,
    /// Output format mode (`pretty` (default), `json`, or `postcard`).
    #[serde(default)]
    pub format: OutputFormat,
    /// Optional declarative path-based redaction configuration.
    #[serde(default)]
    pub redact: Option<RedactConfig>,
    /// Optional declarative burst sampling policy.
    #[serde(default)]
    pub sampling: Option<SamplingPolicy>,
}

/// Full exporter configuration including optional custom placeholder formatters.
#[derive(Clone, Default)]
pub struct ExporterConfig {
    pub meta: ExporterMeta,
    pub formatters: BTreeMap<char, FormatterFn>,
    pub(crate) compiled_redact: Option<Arc<CompiledRedact>>,
}

impl ExporterConfig {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_colors(mut self, colors: Option<u8>) -> Self {
        self.meta.colors = colors;
        self
    }

    pub fn with_max_length(mut self, max_length: usize) -> Self {
        self.meta.max_length = Some(max_length);
        self
    }

    pub fn with_default_level(mut self, level: u8) -> Self {
        self.meta
            .levels
            .get_or_insert_with(BTreeMap::new)
            .insert("default".to_string(), level);
        self
    }

    pub fn with_default_level_name(self, level: &str) -> Result<Self, String> {
        let parsed =
            parse_log_level(level).ok_or_else(|| format!("invalid log level: {level:?}"))?;
        Ok(self.with_default_level(parsed))
    }

    pub fn with_level(mut self, name: impl Into<String>, level: u8) -> Self {
        self.meta
            .levels
            .get_or_insert_with(BTreeMap::new)
            .insert(name.into(), level);
        self
    }

    pub fn with_level_name(self, name: impl Into<String>, level: &str) -> Result<Self, String> {
        let parsed =
            parse_log_level(level).ok_or_else(|| format!("invalid log level: {level:?}"))?;
        Ok(self.with_level(name, parsed))
    }

    /// Merges all directives from `filter` into `meta.levels`.
    pub fn with_level_filter(mut self, filter: &LogLevelFilter) -> Self {
        if filter.is_empty() {
            return self;
        }
        let map = self.meta.levels.get_or_insert_with(BTreeMap::new);
        if let Some(default) = filter.default_level() {
            map.insert("default".to_string(), default);
        }
        for (target, level) in filter.targets() {
            map.insert(target.to_string(), level);
        }
        self
    }

    pub fn with_format(mut self, format: OutputFormat) -> Self {
        self.meta.format = format;
        self
    }

    pub fn with_redact(mut self, redact: RedactConfig) -> Self {
        self.compiled_redact = CompiledRedact::from_config(&redact).map(Arc::new);
        self.meta.redact = Some(redact);
        self
    }

    /// Configures a per-exporter burst sampling policy.
    pub fn with_sampling(mut self, sampling: SamplingPolicy) -> Self {
        self.meta.sampling = Some(sampling);
        self
    }

    pub fn with_formatter(mut self, specifier: char, formatter: FormatterFn) -> Self {
        self.formatters.insert(specifier, formatter);
        self
    }

    pub(crate) fn sync_compiled_redact(&mut self) {
        self.compiled_redact = match &self.meta.redact {
            Some(redact) => match &self.compiled_redact {
                Some(compiled) if compiled.source == *redact => Some(Arc::clone(compiled)),
                _ => CompiledRedact::from_config(redact).map(Arc::new),
            },
            None => None,
        };
    }

    pub(crate) fn resolve_compiled_redact(&self) -> Option<Cow<'_, CompiledRedact>> {
        let redact = self.meta.redact.as_ref()?;
        if redact.paths.is_empty() {
            return None;
        }
        if let Some(compiled) = &self.compiled_redact
            && compiled.source == *redact
        {
            return Some(Cow::Borrowed(compiled.as_ref()));
        }
        CompiledRedact::from_config(redact).map(Cow::Owned)
    }
}

/// Outcome of delivering a message to an exporter.
#[derive(Debug, Clone, PartialEq)]
pub enum ExportOutcome {
    /// Delivered synchronously.
    Delivered,
    /// Failed synchronously with an error.
    Failed(LogError),
    /// Settling asynchronously; caller will invoke [`crate::LoggerService::resolve_export`]
    /// or [`crate::LoggerService::reject_export`] with the returned `(exporter_id, sn)`.
    Pending,
}

/// Log exporter sink.
pub trait Exporter: Send + Sync {
    #[allow(clippy::result_large_err)]
    fn config(&self) -> Result<ExporterConfig, LogError>;
    fn export(&self, message: &Message) -> ExportOutcome;

    /// Returns a shared reference to the exporter's configuration to avoid per-dispatch cloning.
    #[allow(clippy::result_large_err)]
    fn shared_config(&self) -> Result<Arc<ExporterConfig>, LogError> {
        self.config().map(Arc::new)
    }

    /// Exports a message that has already had service-wide and exporter-level redaction applied.
    fn export_pre_redacted(&self, message: &Message) -> ExportOutcome {
        self.export(message)
    }

    /// Flushes any buffered output held by this exporter.
    fn flush(&self) {}

    #[doc(hidden)]
    fn export_pre_redacted_with_context(
        &self,
        message: &Message,
        _is_report: bool,
    ) -> ExportOutcome {
        self.export_pre_redacted(message)
    }

    #[doc(hidden)]
    fn attach_settlement(
        &self,
        _on_resolve: Arc<dyn Fn(u64) + Send + Sync>,
        _on_reject: Arc<dyn Fn(u64, LogError) + Send + Sync>,
    ) {
    }

    #[doc(hidden)]
    fn detach_settlement(&self) {}
}
