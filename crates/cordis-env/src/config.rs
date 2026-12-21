//! Typed configuration deserialization from flat environment key/value pairs.
//!
//! Flat `(key, value)` pairs, [`EnvMap`]/[`LoadedEnv`] instances, or prefixed
//! process environment variables are deserialized directly into any
//! `T: serde::de::DeserializeOwned` struct with on-demand scalar parsing.

use serde::de::value::{Error as DeError, MapDeserializer};
use serde::de::{self, DeserializeOwned, IntoDeserializer, Visitor};

use crate::loader::{EnvError, EnvMap, EnvValueSource, LoadedEnv, is_sensitive_key, parse_bool};

type Parsed<T> = std::result::Result<T, DeError>;

/// One textual environment value whose scalar type is parsed on demand, driven
/// by the target field type requested by `serde`.
struct Scalar<'a> {
    key: &'a str,
    value: &'a str,
    source: Option<&'a EnvValueSource>,
}

impl<'a> Scalar<'a> {
    fn format_error(&self, expected_type: &str) -> String {
        let display_value = if is_sensitive_key(self.key) {
            "[REDACTED]".to_string()
        } else {
            format!("`{}`", self.value)
        };
        match self.source {
            Some(source) => format!(
                "{} [{}]: cannot read {} as {}",
                self.key, source, display_value, expected_type
            ),
            None => format!(
                "{}: cannot read {} as {}",
                self.key, display_value, expected_type
            ),
        }
    }

    fn parse<T: std::str::FromStr>(&self) -> Parsed<T> {
        self.value
            .trim()
            .parse()
            .map_err(|_| de::Error::custom(self.format_error(std::any::type_name::<T>())))
    }
}

impl<'de> IntoDeserializer<'de, DeError> for Scalar<'_> {
    type Deserializer = Self;

    fn into_deserializer(self) -> Self {
        self
    }
}

impl<'de> de::Deserializer<'de> for Scalar<'_> {
    type Error = DeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        visitor.visit_str(self.value)
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        let parsed =
            parse_bool(self.value).ok_or_else(|| de::Error::custom(self.format_error("bool")))?;
        visitor.visit_bool(parsed)
    }

    fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        visitor.visit_i8(self.parse()?)
    }

    fn deserialize_i16<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        visitor.visit_i16(self.parse()?)
    }

    fn deserialize_i32<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        visitor.visit_i32(self.parse()?)
    }

    fn deserialize_i64<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        visitor.visit_i64(self.parse()?)
    }

    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        visitor.visit_u8(self.parse()?)
    }

    fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        visitor.visit_u16(self.parse()?)
    }

    fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        visitor.visit_u32(self.parse()?)
    }

    fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        visitor.visit_u64(self.parse()?)
    }

    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        visitor.visit_f32(self.parse()?)
    }

    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        visitor.visit_f64(self.parse()?)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        visitor.visit_some(self)
    }

    serde::forward_to_deserialize_any! {
        char str string bytes byte_buf unit unit_struct newtype_struct seq tuple
        tuple_struct map struct enum identifier ignored_any
    }
}

fn from_scalars<'a, T, I>(entries: I) -> Result<T, EnvError>
where
    T: DeserializeOwned,
    I: IntoIterator<Item = (&'a str, Scalar<'a>)>,
{
    let source: MapDeserializer<'_, _, DeError> = MapDeserializer::new(entries.into_iter());
    T::deserialize(source).map_err(|error| EnvError::Config(error.to_string()))
}

/// Deserializes a struct from `(key, value)` string pairs.
///
/// Unknown keys are ignored unless the target struct uses `#[serde(deny_unknown_fields)]`;
/// missing keys fall back to `#[serde(default)]` or `Option<T>`.
pub fn from_pairs<'a, T, I>(pairs: I) -> Result<T, EnvError>
where
    T: DeserializeOwned,
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    from_scalars(pairs.into_iter().map(|(key, value)| {
        (
            key,
            Scalar {
                key,
                value,
                source: None,
            },
        )
    }))
}

/// Deserializes a struct from an [`EnvMap`] or [`crate::LoadedEnv`] using variables
/// starting with `prefix`.
///
/// Matching keys have `prefix` stripped and are lowercased before deserialization
/// (for example, `CORDIS_HTTP_MAX_CONNECTIONS=64` with prefix `"CORDIS_HTTP_"` maps
/// to field `max_connections`). Pass `""` to include all keys.
pub fn from_map<T: DeserializeOwned>(map: impl AsRef<EnvMap>, prefix: &str) -> Result<T, EnvError> {
    let vars: Vec<(String, &str, &str)> = map
        .as_ref()
        .iter()
        .filter_map(|(key, value)| {
            key.strip_prefix(prefix)
                .map(|rest| (rest.to_ascii_lowercase(), key, value))
        })
        .collect();
    from_scalars(vars.iter().map(|(field, full_key, value)| {
        (
            field.as_str(),
            Scalar {
                key: full_key,
                value,
                source: Some(&EnvValueSource::ProcessEnv),
            },
        )
    }))
}

/// Deserializes a struct from a [`LoadedEnv`] using variables starting with `prefix`,
/// preserving per-variable `[file:line]` or `[process_env]` provenance on parse errors.
pub fn from_loaded<T: DeserializeOwned>(loaded: &LoadedEnv, prefix: &str) -> Result<T, EnvError> {
    let vars: Vec<(String, &str, &str, Option<&EnvValueSource>)> = loaded
        .env
        .iter()
        .filter_map(|(key, value)| {
            key.strip_prefix(prefix).map(|rest| {
                (
                    rest.to_ascii_lowercase(),
                    key,
                    value,
                    loaded.sources.get(key),
                )
            })
        })
        .collect();
    from_scalars(vars.iter().map(|(field, full_key, value, source)| {
        (
            field.as_str(),
            Scalar {
                key: full_key,
                value,
                source: *source,
            },
        )
    }))
}

/// Deserializes a struct from process environment variables that start with `prefix`.
///
/// `CORDIS_HTTP_MAX_CONNECTIONS=64` with prefix `"CORDIS_HTTP_"` sets `max_connections`.
#[cfg(not(target_arch = "wasm32"))]
pub fn from_env<T: DeserializeOwned>(prefix: &str) -> Result<T, EnvError> {
    let vars: Vec<(String, String, String)> = std::env::vars_os()
        .filter_map(|(key, value)| Some((key.into_string().ok()?, value.into_string().ok()?)))
        .filter_map(|(key, value)| {
            let field = key.strip_prefix(prefix)?.to_ascii_lowercase();
            Some((field, key, value))
        })
        .collect();
    from_scalars(vars.iter().map(|(field, full_key, value)| {
        (
            field.as_str(),
            Scalar {
                key: full_key.as_str(),
                value: value.as_str(),
                source: Some(&EnvValueSource::ProcessEnv),
            },
        )
    }))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde::Deserialize;

    use super::*;
    use crate::loader::{MemoryFileReader, load_env_with_reader};

    fn default_retries() -> u32 {
        3
    }

    #[derive(Debug, PartialEq, Deserialize)]
    struct ServiceConfig {
        host: String,
        port: u16,
        debug: bool,
        ratio: f64,
        offset: i32,
        #[serde(default = "default_retries")]
        retries: u32,
        #[serde(default)]
        label: Option<String>,
        #[serde(default)]
        limit: Option<u64>,
    }

    #[test]
    fn from_pairs_parses_scalars_options_defaults_and_ignores_unknown_keys() {
        let cfg: ServiceConfig = from_pairs([
            ("host", "127.0.0.1"),
            ("port", "8080"),
            ("debug", "true"),
            ("ratio", "2.5"),
            ("offset", "-12"),
            ("label", "primary"),
            ("unknown_extra", "ignored"),
        ])
        .expect("deserialize from pairs");

        assert_eq!(
            cfg,
            ServiceConfig {
                host: "127.0.0.1".into(),
                port: 8080,
                debug: true,
                ratio: 2.5,
                offset: -12,
                retries: 3,
                label: Some("primary".into()),
                limit: None,
            }
        );
    }

    #[test]
    fn from_pairs_reports_parse_errors() {
        let err = from_pairs::<ServiceConfig, _>([
            ("host", "localhost"),
            ("port", "not-a-number"),
            ("debug", "true"),
            ("ratio", "1.0"),
            ("offset", "0"),
        ])
        .unwrap_err();
        assert!(matches!(err, EnvError::Config(ref msg) if msg.contains("u16")));

        let err = from_pairs::<ServiceConfig, _>([
            ("host", "localhost"),
            ("port", "8080"),
            ("debug", "maybe"),
            ("ratio", "1.0"),
            ("offset", "0"),
        ])
        .unwrap_err();
        assert!(matches!(err, EnvError::Config(ref msg) if msg.contains("bool")));

        let err = from_pairs::<ServiceConfig, _>([
            ("host", "localhost"),
            ("port", "8080"),
            ("debug", "false"),
            ("ratio", "xyz"),
            ("offset", "0"),
        ])
        .unwrap_err();
        assert!(matches!(err, EnvError::Config(ref msg) if msg.contains("f64")));
    }

    #[test]
    fn from_map_works_with_env_map_and_loaded_env() {
        let mut raw = BTreeMap::new();
        raw.insert("APP_HOST".into(), "0.0.0.0".into());
        raw.insert("APP_PORT".into(), "9090".into());
        raw.insert("APP_DEBUG".into(), "1".into());
        raw.insert("APP_RATIO".into(), "1.25".into());
        raw.insert("APP_OFFSET".into(), "7".into());
        raw.insert("APP_RETRIES".into(), "5".into());
        raw.insert("APP_LIMIT".into(), "100".into());
        raw.insert("OTHER_KEY".into(), "ignored".into());

        let env_map = EnvMap::new(raw);
        let from_env_map: ServiceConfig =
            from_map(&env_map, "APP_").expect("deserialize from EnvMap");
        assert_eq!(from_env_map.host, "0.0.0.0");
        assert_eq!(from_env_map.port, 9090);
        assert!(from_env_map.debug);
        assert_eq!(from_env_map.retries, 5);
        assert_eq!(from_env_map.limit, Some(100));

        let mut reader = MemoryFileReader::new();
        reader.insert(
            ".env",
            "APP_HOST=10.0.0.1\nAPP_PORT=4000\nAPP_DEBUG=off\nAPP_RATIO=0.5\nAPP_OFFSET=-3\n",
        );
        let loaded = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();
        let from_loaded: ServiceConfig =
            from_map(&loaded, "APP_").expect("deserialize from LoadedEnv");
        assert_eq!(from_loaded.host, "10.0.0.1");
        assert_eq!(from_loaded.port, 4000);
        assert!(!from_loaded.debug);
        assert_eq!(from_loaded.ratio, 0.5);
        assert_eq!(from_loaded.offset, -3);
        assert_eq!(from_loaded.retries, 3);
        assert_eq!(from_loaded.label, None);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    #[allow(unsafe_code)]
    fn from_env_reads_prefixed_process_variables() {
        const PREFIX: &str = "CORDIS_ENV_TEST_TYPED_";
        // SAFETY: Test-only unique prefix; no other test reads or writes these variables.
        unsafe {
            std::env::set_var(format!("{PREFIX}HOST"), "env.local");
            std::env::set_var(format!("{PREFIX}PORT"), "7070");
            std::env::set_var(format!("{PREFIX}DEBUG"), "yes");
            std::env::set_var(format!("{PREFIX}RATIO"), "3.5");
            std::env::set_var(format!("{PREFIX}OFFSET"), "42");
        }

        let result: Result<ServiceConfig, EnvError> = from_env(PREFIX);

        // SAFETY: Test-only unique prefix; cleaning up variables set above.
        unsafe {
            std::env::remove_var(format!("{PREFIX}HOST"));
            std::env::remove_var(format!("{PREFIX}PORT"));
            std::env::remove_var(format!("{PREFIX}DEBUG"));
            std::env::remove_var(format!("{PREFIX}RATIO"));
            std::env::remove_var(format!("{PREFIX}OFFSET"));
        }

        let cfg = result.expect("deserialize from process env");
        assert_eq!(cfg.host, "env.local");
        assert_eq!(cfg.port, 7070);
        assert!(cfg.debug);
        assert_eq!(cfg.ratio, 3.5);
        assert_eq!(cfg.offset, 42);
        assert_eq!(cfg.retries, 3);
    }

    #[test]
    fn from_loaded_reports_file_line_and_process_env_provenance() {
        let mut reader = MemoryFileReader::new();
        reader.insert(
            ".env",
            "APP_HOST=10.0.0.1\nAPP_PORT=not-a-port\nAPP_DEBUG=true\nAPP_RATIO=1.0\nAPP_OFFSET=0\n",
        );
        let loaded = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();
        assert_eq!(
            loaded.sources.get("APP_PORT"),
            Some(&EnvValueSource::File {
                file: "./.env".into(),
                line: 2,
            })
        );

        let err = from_loaded::<ServiceConfig>(&loaded, "APP_").unwrap_err();
        let EnvError::Config(msg) = err else {
            panic!("expected EnvError::Config, got {err:?}");
        };
        assert!(msg.contains("APP_PORT"), "missing key in: {msg}");
        assert!(msg.contains("[./.env:2]"), "missing file:line in: {msg}");
        assert!(msg.contains("u16"), "missing type in: {msg}");

        // Process env override reports [process_env].
        let mut process_env = BTreeMap::new();
        process_env.insert("APP_PORT".into(), "8080".into());
        process_env.insert("APP_DEBUG".into(), "maybe".into());
        let loaded_with_proc = load_env_with_reader(&reader, &process_env).unwrap();
        assert_eq!(
            loaded_with_proc.sources.get("APP_DEBUG"),
            Some(&EnvValueSource::ProcessEnv)
        );
        let err = from_loaded::<ServiceConfig>(&loaded_with_proc, "APP_").unwrap_err();
        let EnvError::Config(msg) = err else {
            panic!("expected EnvError::Config, got {err:?}");
        };
        assert!(msg.contains("APP_DEBUG"), "missing key in: {msg}");
        assert!(
            msg.contains("[process_env]"),
            "missing process_env in: {msg}"
        );
        assert!(msg.contains("bool"), "missing type in: {msg}");
    }

    #[test]
    fn from_loaded_and_from_map_redact_sensitive_keys() {
        #[derive(Debug, Deserialize)]
        struct SecretConfig {
            #[serde(rename = "api_token")]
            _api_token: u32,
        }

        let mut reader = MemoryFileReader::new();
        reader.insert(".env", "APP_API_TOKEN=super-secret-value-999\n");
        let loaded = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();

        let err = from_loaded::<SecretConfig>(&loaded, "APP_").unwrap_err();
        let EnvError::Config(msg) = err else {
            panic!("expected EnvError::Config, got {err:?}");
        };
        assert!(msg.contains("APP_API_TOKEN"), "missing key in: {msg}");
        assert!(msg.contains("[./.env:1]"), "missing file:line in: {msg}");
        assert!(msg.contains("[REDACTED]"), "missing redaction in: {msg}");
        assert!(
            !msg.contains("super-secret-value-999"),
            "secret leaked in error: {msg}"
        );

        let err = from_map::<SecretConfig>(&loaded.env, "APP_").unwrap_err();
        let EnvError::Config(msg) = err else {
            panic!("expected EnvError::Config, got {err:?}");
        };
        assert!(msg.contains("APP_API_TOKEN"), "missing key in: {msg}");
        assert!(
            msg.contains("[process_env]"),
            "missing process_env in: {msg}"
        );
        assert!(msg.contains("[REDACTED]"), "missing redaction in: {msg}");
        assert!(
            !msg.contains("super-secret-value-999"),
            "secret leaked in error: {msg}"
        );
    }

    #[test]
    fn loaded_env_sources_round_trip_through_postcard() {
        let mut reader = MemoryFileReader::new();
        reader.insert(".env", "APP_HOST=127.0.0.1\nAPP_PORT=8080\n");
        let mut process_env = BTreeMap::new();
        process_env.insert("APP_DEBUG".into(), "true".into());

        let loaded = load_env_with_reader(&reader, &process_env).unwrap();
        let bytes = postcard::to_allocvec(&loaded).expect("encode LoadedEnv");
        let decoded: LoadedEnv = postcard::from_bytes(&bytes).expect("decode LoadedEnv");
        assert_eq!(decoded, loaded);
        assert_eq!(
            decoded.sources.get("APP_HOST"),
            Some(&EnvValueSource::File {
                file: "./.env".into(),
                line: 1,
            })
        );
        assert_eq!(
            decoded.sources.get("APP_DEBUG"),
            Some(&EnvValueSource::ProcessEnv)
        );
    }
}
