//! Typed configuration deserialization from environment key/value pairs.
//!
//! Flat or nested `(key, value)` pairs, [`EnvMap`]/[`LoadedEnv`] instances, or prefixed
//! process environment variables are deserialized directly into any
//! `T: serde::de::DeserializeOwned` type with on-demand scalar, collection, enum,
//! newtype, map, and nested struct parsing.

mod de;
mod tree;

use std::borrow::Cow;

use serde::de::DeserializeOwned;

use crate::loader::{EnvError, EnvMap, EnvValueSource, LoadedEnv, is_sensitive_key};

use self::de::Scalar;
use self::tree::from_scalars;

/// Options controlling nested key splitting, delimited list parsing, and
/// empty-value handling during environment deserialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvDeserializeOptions {
    /// Separator used to split flat keys into nested paths (default `"__"`).
    ///
    /// When empty (`""`), nested key splitting is disabled and keys are kept flat.
    pub nested_separator: String,
    /// Delimiter used to split scalar values into sequences and tuples (default `','`).
    pub list_delimiter: char,
    /// Treat empty string values (`""`) as `None` when deserializing `Option<T>`
    /// fields (default `true`).
    ///
    /// Whitespace-only values (for example `"   "`) are not considered empty, and
    /// non-optional `String` fields continue to deserialize `""` as an empty string.
    pub empty_as_none: bool,
}

impl Default for EnvDeserializeOptions {
    fn default() -> Self {
        Self {
            nested_separator: "__".to_string(),
            list_delimiter: ',',
            empty_as_none: true,
        }
    }
}

/// Deserializes a struct from `(key, value)` string pairs using default [`EnvDeserializeOptions`].
///
/// Unknown keys are ignored unless the target struct uses `#[serde(deny_unknown_fields)]`;
/// missing keys fall back to `#[serde(default)]` or `Option<T>`.
pub fn from_pairs<'a, T, I>(pairs: I) -> Result<T, EnvError>
where
    T: DeserializeOwned,
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    from_pairs_with_options(pairs, &EnvDeserializeOptions::default())
}

/// Deserializes a struct from `(key, value)` string pairs with custom [`EnvDeserializeOptions`].
pub fn from_pairs_with_options<'a, T, I>(
    pairs: I,
    options: &EnvDeserializeOptions,
) -> Result<T, EnvError>
where
    T: DeserializeOwned,
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    from_scalars(
        pairs.into_iter().map(|(key, value)| {
            (
                key,
                Scalar {
                    key,
                    value: Cow::Borrowed(value),
                    source: None,
                    list_delimiter: options.list_delimiter,
                    is_secret: is_sensitive_key(key),
                    empty_as_none: options.empty_as_none,
                },
            )
        }),
        options,
    )
}

/// Deserializes a struct from an [`EnvMap`] or [`crate::LoadedEnv`] using variables
/// starting with `prefix` and default [`EnvDeserializeOptions`].
///
/// Matching keys have `prefix` stripped and are lowercased before deserialization
/// (for example, `CORDIS_HTTP_MAX_CONNECTIONS=64` with prefix `"CORDIS_HTTP_"` maps
/// to field `max_connections`). Pass `""` to include all keys.
pub fn from_map<T: DeserializeOwned>(map: impl AsRef<EnvMap>, prefix: &str) -> Result<T, EnvError> {
    from_map_with_options(map, prefix, &EnvDeserializeOptions::default())
}

/// Deserializes a struct from an [`EnvMap`] or [`crate::LoadedEnv`] using variables
/// starting with `prefix` and custom [`EnvDeserializeOptions`].
pub fn from_map_with_options<T: DeserializeOwned>(
    map: impl AsRef<EnvMap>,
    prefix: &str,
    options: &EnvDeserializeOptions,
) -> Result<T, EnvError> {
    let env_map = map.as_ref();
    let vars: Vec<(String, &str, &str)> = env_map
        .iter()
        .filter_map(|(key, value)| {
            key.strip_prefix(prefix)
                .map(|rest| (rest.to_ascii_lowercase(), key, value))
        })
        .collect();
    from_scalars(
        vars.iter().map(|(field, full_key, value)| {
            (
                field.as_str(),
                Scalar {
                    key: full_key,
                    value: Cow::Borrowed(value),
                    source: Some(&EnvValueSource::ProcessEnv),
                    list_delimiter: options.list_delimiter,
                    is_secret: env_map.is_secret_key(full_key),
                    empty_as_none: options.empty_as_none,
                },
            )
        }),
        options,
    )
}

/// Deserializes a struct from a [`LoadedEnv`] using variables starting with `prefix`,
/// preserving per-variable `[file:line]` or `[process_env]` provenance on parse errors.
pub fn from_loaded<T: DeserializeOwned>(loaded: &LoadedEnv, prefix: &str) -> Result<T, EnvError> {
    from_loaded_with_options(loaded, prefix, &EnvDeserializeOptions::default())
}

/// Deserializes a struct from a [`LoadedEnv`] using variables starting with `prefix`
/// and custom [`EnvDeserializeOptions`], preserving per-variable `[file:line]` or
/// `[process_env]` provenance on parse errors.
pub fn from_loaded_with_options<T: DeserializeOwned>(
    loaded: &LoadedEnv,
    prefix: &str,
    options: &EnvDeserializeOptions,
) -> Result<T, EnvError> {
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
    from_scalars(
        vars.iter().map(|(field, full_key, value, source)| {
            (
                field.as_str(),
                Scalar {
                    key: full_key,
                    value: Cow::Borrowed(value),
                    source: *source,
                    list_delimiter: options.list_delimiter,
                    is_secret: loaded.env.is_secret_key(full_key),
                    empty_as_none: options.empty_as_none,
                },
            )
        }),
        options,
    )
}

/// Deserializes a struct from process environment variables that start with `prefix`.
///
/// `CORDIS_HTTP_MAX_CONNECTIONS=64` with prefix `"CORDIS_HTTP_"` sets `max_connections`.
#[cfg(not(target_arch = "wasm32"))]
pub fn from_env<T: DeserializeOwned>(prefix: &str) -> Result<T, EnvError> {
    from_env_with_options(prefix, &EnvDeserializeOptions::default())
}

/// Deserializes a struct from process environment variables that start with `prefix`
/// using custom [`EnvDeserializeOptions`].
#[cfg(not(target_arch = "wasm32"))]
pub fn from_env_with_options<T: DeserializeOwned>(
    prefix: &str,
    options: &EnvDeserializeOptions,
) -> Result<T, EnvError> {
    let vars: Vec<(String, String, String)> = std::env::vars_os()
        .filter_map(|(key, value)| Some((key.into_string().ok()?, value.into_string().ok()?)))
        .filter_map(|(key, value)| {
            let field = key.strip_prefix(prefix)?.to_ascii_lowercase();
            Some((field, key, value))
        })
        .collect();
    from_scalars(
        vars.iter().map(|(field, full_key, value)| {
            (
                field.as_str(),
                Scalar {
                    key: full_key.as_str(),
                    value: Cow::Borrowed(value.as_str()),
                    source: Some(&EnvValueSource::ProcessEnv),
                    list_delimiter: options.list_delimiter,
                    is_secret: is_sensitive_key(full_key),
                    empty_as_none: options.empty_as_none,
                },
            )
        }),
        options,
    )
}
