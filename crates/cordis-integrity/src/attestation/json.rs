use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::value::{AttestationValue, DEFAULT_VALUE_LIMITS, MAX_ATTESTATION_VALUE_DEPTH, check_value_depth, de_attestation_map};
use crate::error::{IntegrityError, check_limit, ser_err};

pub(super) fn to_vec<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, IntegrityError> {
  serde_json::to_vec(value).map_err(ser_err)
}

pub(super) fn to_string_bounded<T: Serialize + ?Sized>(value: &T, max_bytes: usize, limit_kind: &'static str) -> Result<String, IntegrityError> {
  let json = serde_json::to_string(value).map_err(ser_err)?;
  check_limit(json.len(), max_bytes, limit_kind)?;
  Ok(json)
}

pub(super) fn from_str_bounded<T: DeserializeOwned>(json: &str, max_bytes: usize, limit_kind: &'static str) -> Result<T, IntegrityError> {
  check_limit(json.len(), max_bytes, limit_kind)?;
  serde_json::from_str(json).map_err(ser_err)
}

pub(super) fn from_slice_bounded<T: DeserializeOwned>(bytes: &[u8], max_bytes: usize, limit_kind: &'static str) -> Result<T, IntegrityError> {
  check_limit(bytes.len(), max_bytes, limit_kind)?;
  serde_json::from_slice(bytes).map_err(ser_err)
}

impl AttestationValue {
  /// Converts a `serde_json::Value::Object` into a canonical `BTreeMap<String, AttestationValue>`,
  /// rejecting non-object values, excessive nesting depth, and non-finite or unrepresentable JSON numbers.
  pub fn try_from_json_object(value: serde_json::Value) -> Result<BTreeMap<String, Self>, IntegrityError> {
    if !value.is_object() {
      return Err(ser_err("expected a JSON object for attestation parameters"));
    }
    de_attestation_map(value, &DEFAULT_VALUE_LIMITS).map_err(ser_err)
  }
}

impl TryFrom<serde_json::Value> for AttestationValue {
  type Error = IntegrityError;

  fn try_from(value: serde_json::Value) -> Result<Self, Self::Error> {
    Self::deserialize(value).map_err(ser_err)
  }
}

impl TryFrom<AttestationValue> for serde_json::Value {
  type Error = IntegrityError;

  fn try_from(value: AttestationValue) -> Result<Self, Self::Error> {
    check_value_depth(&value, 0, MAX_ATTESTATION_VALUE_DEPTH)?;
    serde_json::to_value(&value).map_err(ser_err)
  }
}
