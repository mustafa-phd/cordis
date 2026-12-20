//! Typed configuration deserialization from flat environment key/value pairs.
//!
//! Flat `(key, value)` pairs, [`EnvMap`]/[`LoadedEnv`] instances, or prefixed
//! process environment variables are deserialized directly into any
//! `T: serde::de::DeserializeOwned` struct with on-demand scalar parsing.

use serde::de::value::{Error as DeError, MapDeserializer};
use serde::de::{self, DeserializeOwned, IntoDeserializer, Visitor};

use crate::loader::{parse_bool, EnvError, EnvMap};

type Parsed<T> = std::result::Result<T, DeError>;

/// One textual environment value whose scalar type is parsed on demand, driven
/// by the target field type requested by `serde`.
struct Scalar<'a>(&'a str);

impl<'a> Scalar<'a> {
    fn parse<T: std::str::FromStr>(&self) -> Parsed<T> {
        self.0.trim().parse().map_err(|_| {
            de::Error::custom(format!(
                "cannot read `{}` as {}",
                self.0,
                std::any::type_name::<T>()
            ))
        })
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
        visitor.visit_str(self.0)
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Parsed<V::Value> {
        let parsed = parse_bool(self.0)
            .ok_or_else(|| de::Error::custom(format!("cannot read `{}` as bool", self.0)))?;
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

/// Deserializes a struct from `(key, value)` string pairs.
///
/// Unknown keys are ignored unless the target struct uses `#[serde(deny_unknown_fields)]`;
/// missing keys fall back to `#[serde(default)]` or `Option<T>`.
pub fn from_pairs<'a, T, I>(pairs: I) -> Result<T, EnvError>
where
    T: DeserializeOwned,
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let entries = pairs.into_iter().map(|(key, value)| (key, Scalar(value)));
    let source: MapDeserializer<'_, _, DeError> = MapDeserializer::new(entries);
    T::deserialize(source).map_err(|error| EnvError::Config(error.to_string()))
}

/// Deserializes a struct from an [`EnvMap`] or [`crate::LoadedEnv`] using variables
/// starting with `prefix`.
///
/// Matching keys have `prefix` stripped and are lowercased before deserialization
/// (for example, `CORDIS_HTTP_MAX_CONNECTIONS=64` with prefix `"CORDIS_HTTP_"` maps
/// to field `max_connections`). Pass `""` to include all keys.
pub fn from_map<T: DeserializeOwned>(map: impl AsRef<EnvMap>, prefix: &str) -> Result<T, EnvError> {
    let vars: Vec<(String, &str)> = map
        .as_ref()
        .iter()
        .filter_map(|(key, value)| {
            key.strip_prefix(prefix)
                .map(|rest| (rest.to_ascii_lowercase(), value))
        })
        .collect();
    from_pairs(vars.iter().map(|(key, value)| (key.as_str(), *value)))
}

/// Deserializes a struct from process environment variables that start with `prefix`.
///
/// `CORDIS_HTTP_MAX_CONNECTIONS=64` with prefix `"CORDIS_HTTP_"` sets `max_connections`.
#[cfg(not(target_arch = "wasm32"))]
pub fn from_env<T: DeserializeOwned>(prefix: &str) -> Result<T, EnvError> {
    let vars: Vec<(String, String)> = std::env::vars_os()
        .filter_map(|(key, value)| Some((key.into_string().ok()?, value.into_string().ok()?)))
        .filter_map(|(key, value)| {
            key.strip_prefix(prefix)
                .map(|rest| (rest.to_ascii_lowercase(), value))
        })
        .collect();
    from_pairs(
        vars.iter()
            .map(|(key, value)| (key.as_str(), value.as_str())),
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde::Deserialize;

    use super::*;
    use crate::loader::{load_env_with_reader, MemoryFileReader};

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
    fn from_env_reads_prefixed_process_variables() {
        const PREFIX: &str = "CORDIS_ENV_TEST_TYPED_";
        std::env::set_var(format!("{PREFIX}HOST"), "env.local");
        std::env::set_var(format!("{PREFIX}PORT"), "7070");
        std::env::set_var(format!("{PREFIX}DEBUG"), "yes");
        std::env::set_var(format!("{PREFIX}RATIO"), "3.5");
        std::env::set_var(format!("{PREFIX}OFFSET"), "42");

        let result: Result<ServiceConfig, EnvError> = from_env(PREFIX);

        std::env::remove_var(format!("{PREFIX}HOST"));
        std::env::remove_var(format!("{PREFIX}PORT"));
        std::env::remove_var(format!("{PREFIX}DEBUG"));
        std::env::remove_var(format!("{PREFIX}RATIO"));
        std::env::remove_var(format!("{PREFIX}OFFSET"));

        let cfg = result.expect("deserialize from process env");
        assert_eq!(cfg.host, "env.local");
        assert_eq!(cfg.port, 7070);
        assert!(cfg.debug);
        assert_eq!(cfg.ratio, 3.5);
        assert_eq!(cfg.offset, 42);
        assert_eq!(cfg.retries, 3);
    }
}
