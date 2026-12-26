//! Configuration value and schema re-exports and bounded-depth serde deserializers.

use cordis_integrity::config_de::{ConfigDecodeError, ConfigDecodeOptions, ConfigNode, ConfigNodeKind, deserialize_config_node};
use cordis_package_wasm::wire::codec::GuestError;
pub use cordis_package_wasm::wire::config::{ConfigFieldSchema, ConfigFieldType, ConfigSchema, MAX_CONFIG_DECODE_DEPTH, WireConfigValue};
use serde::de::DeserializeOwned;

#[derive(Clone, Copy)]
struct WireConfigNode<'a>(&'a WireConfigValue);

impl<'de> ConfigNode<'de> for WireConfigNode<'de> {
  #[inline]
  fn kind(self) -> ConfigNodeKind<'de> {
    match self.0 {
      WireConfigValue::Null => ConfigNodeKind::Null,
      WireConfigValue::Bool(b) => ConfigNodeKind::Bool(*b),
      WireConfigValue::Int(i) => ConfigNodeKind::Int(*i),
      WireConfigValue::Float(f) => ConfigNodeKind::Float(*f),
      WireConfigValue::String(s) => ConfigNodeKind::String(s.as_str()),
      WireConfigValue::Array(items) => ConfigNodeKind::Array(items.len()),
      WireConfigValue::Object(entries) => ConfigNodeKind::Object(entries.len()),
    }
  }

  #[inline]
  fn array_get(self, index: usize) -> Option<Self> {
    match self.0 {
      WireConfigValue::Array(items) => items.get(index).map(Self),
      _ => None,
    }
  }

  #[inline]
  fn object_get(self, index: usize) -> Option<(&'de str, Self)> {
    match self.0 {
      WireConfigValue::Object(entries) => entries.get(index).map(|(k, v)| (k.as_str(), Self(v))),
      _ => None,
    }
  }
}

/// Deserializes a [`WireConfigValue`] (wire-compatible with `cordis_spec::ConfigValue`)
/// into any `serde::Deserialize` config type `T`, enforcing [`MAX_CONFIG_DECODE_DEPTH`].
pub fn decode_wire_config<T: DeserializeOwned>(value: &WireConfigValue) -> Result<T, GuestError> {
  let opts = ConfigDecodeOptions { reject_non_finite_floats: true, check_ignored_depth: true, checked_int_narrowing: true, ..ConfigDecodeOptions::new(MAX_CONFIG_DECODE_DEPTH) };
  deserialize_config_node(WireConfigNode(value), opts).map_err(|err| match err {
    ConfigDecodeError::DepthExceeded { max } => GuestError::DepthExceeded { max },
    ConfigDecodeError::Message(msg) => GuestError::ConfigDecode(msg),
  })
}

#[cfg(feature = "runtime")]
fn check_wire_config_depth(value: &WireConfigValue, depth: usize, max_depth: usize) -> Result<(), GuestError> {
  if depth > max_depth {
    return Err(GuestError::DepthExceeded { max: max_depth });
  }
  match value {
    WireConfigValue::Array(items) => {
      for item in items {
        check_wire_config_depth(item, depth + 1, max_depth)?;
      }
      Ok(())
    }
    WireConfigValue::Object(entries) => {
      for (_, item) in entries {
        check_wire_config_depth(item, depth + 1, max_depth)?;
      }
      Ok(())
    }
    _ => Ok(()),
  }
}

/// Decodes `postcard`-encoded [`WireConfigValue`] bytes into `T` via the shared
/// `cordis-integrity` [`ConfigNode`] deserializer with bounded wire and config nesting depth.
#[cfg(feature = "runtime")]
pub(crate) fn decode_wire_config_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GuestError> {
  let value: WireConfigValue = crate::runtime::decode_fast(bytes)?;
  check_wire_config_depth(&value, 0, MAX_CONFIG_DECODE_DEPTH)?;
  decode_wire_config(&value)
}
