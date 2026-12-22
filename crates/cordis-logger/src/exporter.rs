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
    #[default]
    Pretty,
    Json,
    Postcard,
}

impl OutputFormat {
    pub fn parse(raw: &str) -> Option<Self> {
        let t = raw.trim();
        if t.eq_ignore_ascii_case("pretty") {
            Some(Self::Pretty)
        } else if t.eq_ignore_ascii_case("json") {
            Some(Self::Json)
        } else if t.eq_ignore_ascii_case("postcard") {
            Some(Self::Postcard)
        } else {
            None
        }
    }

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

impl<'de> Deserialize<'de> for LevelEntry {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = LevelEntry;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a numeric log level (0-253) or level name")
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                u8::try_from(v)
                    .ok()
                    .filter(|&l| l <= MAX_NUMERIC_LOG_LEVEL)
                    .map(LevelEntry)
                    .ok_or_else(|| E::custom(format!("log level out of range: {v}")))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                u64::try_from(v)
                    .map_err(|_| E::custom(format!("log level out of range: {v}")))
                    .and_then(|u| self.visit_u64(u))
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

fn deserialize_levels<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<BTreeMap<String, u8>>, D::Error> {
    if !d.is_human_readable() {
        return Option::<BTreeMap<String, u8>>::deserialize(d);
    }
    Ok(Option::<BTreeMap<String, LevelEntry>>::deserialize(d)?
        .map(|m| m.into_iter().map(|(k, v)| (k, v.0)).collect()))
}

fn deserialize_optional_level<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<u8>, D::Error> {
    if !d.is_human_readable() {
        return Option::<u8>::deserialize(d);
    }
    Ok(Option::<LevelEntry>::deserialize(d)?.map(|e| e.0))
}

/// Declarative per-exporter burst sampling policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SamplingPolicy {
    pub tick_ms: u64,
    pub initial: u64,
    pub thereafter: u64,
    #[serde(default, deserialize_with = "deserialize_optional_level")]
    pub min_level: Option<u8>,
}

impl SamplingPolicy {
    pub const fn new(tick_ms: u64, initial: u64, thereafter: u64) -> Self {
        Self {
            tick_ms,
            initial,
            thereafter,
            min_level: None,
        }
    }

    pub fn with_min_level(mut self, level: impl Into<u8>) -> Self {
        self.min_level = Some(level.into());
        self
    }

    pub fn with_min_level_name(self, level: &str) -> Result<Self, String> {
        let parsed =
            parse_log_level(level).ok_or_else(|| format!("invalid log level: {level:?}"))?;
        Ok(self.with_min_level(parsed))
    }
}

/// Serializable configuration subset for an exporter.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExporterMeta {
    pub colors: Option<u8>,
    pub max_length: Option<usize>,
    #[serde(default, deserialize_with = "deserialize_levels")]
    pub levels: Option<BTreeMap<String, u8>>,
    #[serde(default)]
    pub format: OutputFormat,
    #[serde(default)]
    pub redact: Option<RedactConfig>,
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

    pub fn with_default_level(self, level: u8) -> Self {
        self.with_level("default", level)
    }

    pub fn with_default_level_name(self, level: &str) -> Result<Self, String> {
        self.with_level_name("default", level)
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

    pub fn with_level_filter(mut self, filter: &LogLevelFilter) -> Self {
        if !filter.is_empty() {
            let map = self.meta.levels.get_or_insert_with(BTreeMap::new);
            if let Some(default) = filter.default_level() {
                map.insert("default".to_string(), default);
            }
            for (target, level) in filter.targets() {
                map.insert(target.to_string(), level);
            }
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

    pub fn with_sampling(mut self, sampling: SamplingPolicy) -> Self {
        self.meta.sampling = Some(sampling);
        self
    }

    pub fn with_formatter(mut self, specifier: char, formatter: FormatterFn) -> Self {
        self.formatters.insert(specifier, formatter);
        self
    }

    pub(crate) fn sync_compiled_redact(&mut self) {
        self.compiled_redact = self.meta.redact.as_ref().and_then(|r| {
            self.compiled_redact
                .as_ref()
                .filter(|c| c.source == *r)
                .cloned()
                .or_else(|| CompiledRedact::from_config(r).map(Arc::new))
        });
    }

    pub(crate) fn resolve_compiled_redact(&self) -> Option<Cow<'_, CompiledRedact>> {
        let redact = self.meta.redact.as_ref().filter(|r| !r.paths.is_empty())?;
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
    Delivered,
    Failed(LogError),
    Pending,
}

/// Log exporter sink.
pub trait Exporter: Send + Sync {
    #[allow(clippy::result_large_err)]
    fn config(&self) -> Result<ExporterConfig, LogError>;
    fn export(&self, message: &Message) -> ExportOutcome;

    #[allow(clippy::result_large_err)]
    fn shared_config(&self) -> Result<Arc<ExporterConfig>, LogError> {
        self.config().map(Arc::new)
    }

    fn export_pre_redacted(&self, message: &Message) -> ExportOutcome {
        self.export(message)
    }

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
