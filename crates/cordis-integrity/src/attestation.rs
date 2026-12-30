//! DSSE (Dead Simple Signing Envelope), in-toto Attestation Statement v1, and
//! SLSA Provenance v1.0 supply-chain attestation primitives backed by ML-DSA-65
//! and [`TrustStore`].

use crate::codec::{decode_hex_array, is_lowercase_hex};
use crate::error::{IntegrityError, check_bounded_str, check_digest, check_limit, ser_err};
use crate::fxhash::{FxHashMap, FxHashSet};
use crate::hash::{Blake3Hash, StackBlake3Hasher, blake3_hash, constant_time_eq_bytes};
use crate::pqc::{ML_DSA_65_SIGNATURE_LEN, MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, current_unix_secs, sign_bytes};
use crate::trust_store::{KeyRoles, TrustStore};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;

pub const DSSE_PAE_PREFIX: &str = "DSSEv1";
pub const IN_TOTO_STATEMENT_V1_TYPE: &str = "https://in-toto.io/Statement/v1";
pub const IN_TOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
pub const SLSA_PROVENANCE_V1_PREDICATE_TYPE: &str = "https://slsa.dev/provenance/v1";
pub const DSSE_ATTESTATION_LEDGER_KIND: &str = "dsse_attestation";
pub const MAX_DSSE_ENVELOPE_BYTES: usize = 512 * 1024;
pub const MAX_DSSE_PAYLOAD_TYPE_BYTES: usize = 256;
pub const MAX_DSSE_PAYLOAD_BYTES: usize = 256 * 1024;
pub const MAX_DSSE_SIGNATURES: usize = 16;
pub const MAX_DSSE_KEYID_BYTES: usize = 64;
pub const MAX_IN_TOTO_SUBJECTS: usize = 64;
pub const MAX_IN_TOTO_DIGESTS_PER_SUBJECT: usize = 8;
pub const MAX_IN_TOTO_DESCRIPTOR_URI_BYTES: usize = 2048;
pub const MAX_IN_TOTO_DESCRIPTOR_CONTENT_BYTES: usize = 64 * 1024;
pub const MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS: usize = 32;
pub const MAX_IN_TOTO_DESCRIPTOR_ANNOTATION_KEY_BYTES: usize = 128;
pub const MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS_BYTES: usize = 16 * 1024;
pub const MAX_SLSA_BUILDER_VERSIONS: usize = 32;
pub const MAX_SLSA_BUILDER_VERSION_KEY_BYTES: usize = 128;
pub const MAX_SLSA_BUILDER_VERSION_VALUE_BYTES: usize = 256;
pub const MAX_SLSA_INVOCATION_ID_BYTES: usize = 256;
pub const MAX_SLSA_TIMESTAMP_BYTES: usize = 64;

const MAX_DSSE_SIG_B64_BYTES: usize = ML_DSA_65_SIGNATURE_LEN.div_ceil(3) * 4;
const MAX_DSSE_PAYLOAD_B64_BYTES: usize = MAX_DSSE_PAYLOAD_BYTES.div_ceil(3) * 4;
const MAX_IN_TOTO_DESCRIPTOR_CONTENT_B64_BYTES: usize = MAX_IN_TOTO_DESCRIPTOR_CONTENT_BYTES.div_ceil(3) * 4;
const MAX_IN_TOTO_DIGEST_ALG_BYTES: usize = 32;
const MAX_IN_TOTO_DIGEST_HEX_BYTES: usize = 128;
const DSSE_ML_DSA_65_CONTEXT: &[u8] = b"cordis:integrity:dsse:v1";
const DSSE_ENVELOPE_DIGEST_DOMAIN: &[u8] = b"cordis:integrity:dsse-envelope:v1\0";

fn is_valid_lowercase_hex(hex: &str) -> bool {
  !hex.is_empty() && hex.len().is_multiple_of(2) && is_lowercase_hex(hex)
}

fn parse_ascii_digits_u32(bytes: &[u8]) -> Option<u32> {
  if bytes.is_empty() {
    return None;
  }
  let mut val = 0u32;
  for &b in bytes {
    if !b.is_ascii_digit() {
      return None;
    }
    val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
  }
  Some(val)
}

fn is_valid_rfc3339_timestamp(ts: &str) -> bool {
  let b = ts.as_bytes();
  if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't') || b[13] != b':' || b[16] != b':' {
    return false;
  }
  let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
    parse_ascii_digits_u32(&b[0..4]),
    parse_ascii_digits_u32(&b[5..7]),
    parse_ascii_digits_u32(&b[8..10]),
    parse_ascii_digits_u32(&b[11..13]),
    parse_ascii_digits_u32(&b[14..16]),
    parse_ascii_digits_u32(&b[17..19]),
  ) else {
    return false;
  };
  if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 60 {
    return false;
  }
  let is_leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
  let max_day = match month {
    1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
    4 | 6 | 9 | 11 => 30,
    2 if is_leap => 29,
    2 => 28,
    _ => return false,
  };
  if day == 0 || day > max_day {
    return false;
  }
  let mut idx = 19;
  if b.get(idx) == Some(&b'.') {
    idx += 1;
    let frac_start = idx;
    while b.get(idx).is_some_and(u8::is_ascii_digit) {
      idx += 1;
    }
    if idx == frac_start {
      return false;
    }
  }
  match &b[idx..] {
    [b'Z' | b'z'] => true,
    [b'+' | b'-', h1, h2, b':', m1, m2] => matches!((parse_ascii_digits_u32(&[*h1, *h2]), parse_ascii_digits_u32(&[*m1, *m2])), (Some(h), Some(m)) if h <= 23 && m <= 59),
    _ => false,
  }
}

fn validate_rfc3339_timestamp(ts: &str, field: &'static str) -> Result<(), IntegrityError> {
  check_bounded_str(ts.len(), MAX_SLSA_TIMESTAMP_BYTES, field, Some("SLSA metadata timestamp cannot be empty"))?;
  if !is_valid_rfc3339_timestamp(ts) {
    return Err(ser_err(format!("invalid RFC 3339 timestamp in {field}: {ts:?}")));
  }
  Ok(())
}

mod binary_json {
  use serde::{Deserialize, Deserializer, Serialize, Serializer};
  use std::collections::BTreeMap;

  #[derive(Serialize)]
  enum ValueRef<'a> {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    String(&'a str),
    Array(ArrayRef<'a>),
    Object(ObjectRef<'a>),
  }

  struct ArrayRef<'a>(&'a [serde_json::Value]);
  impl Serialize for ArrayRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      serializer.collect_seq(self.0.iter().map(ValueRef::from_value))
    }
  }

  struct ObjectRef<'a>(&'a serde_json::Map<String, serde_json::Value>);
  impl Serialize for ObjectRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      serializer.collect_map(self.0.iter().map(|(k, v)| (k.as_str(), ValueRef::from_value(v))))
    }
  }

  struct BTreeMapRef<'a>(&'a BTreeMap<String, serde_json::Value>);
  impl Serialize for BTreeMapRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      serializer.collect_map(self.0.iter().map(|(k, v)| (k.as_str(), ValueRef::from_value(v))))
    }
  }

  impl<'a> ValueRef<'a> {
    fn from_value(v: &'a serde_json::Value) -> Self {
      match v {
        serde_json::Value::Null => Self::Null,
        serde_json::Value::Bool(b) => Self::Bool(*b),
        serde_json::Value::Number(n) => {
          if let Some(u) = n.as_u64() {
            Self::Uint(u)
          } else if let Some(i) = n.as_i64() {
            Self::Int(i)
          } else {
            Self::Float(n.as_f64().unwrap_or(0.0))
          }
        }
        serde_json::Value::String(s) => Self::String(s.as_str()),
        serde_json::Value::Array(arr) => Self::Array(ArrayRef(arr)),
        serde_json::Value::Object(map) => Self::Object(ObjectRef(map)),
      }
    }
  }

  #[derive(Deserialize)]
  enum OwnedValue {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    String(String),
    Array(Vec<OwnedValue>),
    Object(BTreeMap<String, OwnedValue>),
  }

  impl OwnedValue {
    fn into_value<E: serde::de::Error>(self) -> Result<serde_json::Value, E> {
      match self {
        Self::Null => Ok(serde_json::Value::Null),
        Self::Bool(b) => Ok(serde_json::Value::Bool(b)),
        Self::Int(i) => Ok(serde_json::Value::from(i)),
        Self::Uint(u) => Ok(serde_json::Value::from(u)),
        Self::Float(f) => serde_json::Number::from_f64(f).map(serde_json::Value::Number).ok_or_else(|| E::custom("non-finite float in binary JSON value")),
        Self::String(s) => Ok(serde_json::Value::String(s)),
        Self::Array(arr) => arr.into_iter().map(Self::into_value).collect::<Result<Vec<_>, _>>().map(serde_json::Value::Array),
        Self::Object(map) => {
          let mut out = serde_json::Map::with_capacity(map.len());
          for (k, v) in map {
            out.insert(k, v.into_value()?);
          }
          Ok(serde_json::Value::Object(out))
        }
      }
    }
  }

  pub(super) mod value {
    use super::*;

    pub(in super::super) fn serialize<S: Serializer>(v: &serde_json::Value, serializer: S) -> Result<S::Ok, S::Error> {
      if serializer.is_human_readable() { v.serialize(serializer) } else { ValueRef::from_value(v).serialize(serializer) }
    }

    pub(in super::super) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<serde_json::Value, D::Error> {
      if deserializer.is_human_readable() { serde_json::Value::deserialize(deserializer) } else { OwnedValue::deserialize(deserializer)?.into_value() }
    }
  }

  pub(super) mod opt_value {
    use super::*;

    pub(in super::super) fn serialize<S: Serializer>(v: &Option<serde_json::Value>, serializer: S) -> Result<S::Ok, S::Error> {
      if serializer.is_human_readable() { v.serialize(serializer) } else { v.as_ref().map(ValueRef::from_value).serialize(serializer) }
    }

    pub(in super::super) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<serde_json::Value>, D::Error> {
      if deserializer.is_human_readable() { Option::<serde_json::Value>::deserialize(deserializer) } else { Option::<OwnedValue>::deserialize(deserializer)?.map(OwnedValue::into_value).transpose() }
    }
  }

  pub(super) mod opt_map {
    use super::*;

    pub(in super::super) fn serialize<S: Serializer>(v: &Option<BTreeMap<String, serde_json::Value>>, serializer: S) -> Result<S::Ok, S::Error> {
      if serializer.is_human_readable() { v.serialize(serializer) } else { v.as_ref().map(BTreeMapRef).serialize(serializer) }
    }

    pub(in super::super) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<BTreeMap<String, serde_json::Value>>, D::Error> {
      if deserializer.is_human_readable() {
        Option::<BTreeMap<String, serde_json::Value>>::deserialize(deserializer)
      } else {
        let Some(map) = Option::<BTreeMap<String, OwnedValue>>::deserialize(deserializer)? else { return Ok(None) };
        let mut out = BTreeMap::new();
        for (k, val) in map {
          out.insert(k, val.into_value()?);
        }
        Ok(Some(out))
      }
    }
  }
}

/// Computes canonical DSSE Pre-Authentication Encoding:
/// `DSSEv1 <typeLen> <type> <payloadLen> <payload>` using exact ASCII byte lengths.
pub fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
  let type_bytes = payload_type.as_bytes();
  let mut header = String::with_capacity(DSSE_PAE_PREFIX.len() + type_bytes.len() + 48);
  let _ = write!(header, "{DSSE_PAE_PREFIX} {} {payload_type} {} ", type_bytes.len(), payload.len());
  let mut out = Vec::with_capacity(header.len() + payload.len());
  out.extend_from_slice(header.as_bytes());
  out.extend_from_slice(payload);
  out
}

/// Single DSSE signature entry binding a hex `Blake3Hash` key ID and base64 ML-DSA-65 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseSignature {
  pub keyid: String,
  pub sig: String,
}

/// Dead Simple Signing Envelope (DSSE) with `payloadType`, base64 `payload`, and ML-DSA-65 `signatures`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DsseEnvelope {
  pub payload_type: String,
  pub payload: String,
  pub signatures: Vec<DsseSignature>,
}

impl DsseEnvelope {
  fn sign_with(sk: &MlDsa65SecretKey, payload_type: String, payload: &[u8], deterministic: bool) -> Result<Self, IntegrityError> {
    check_bounded_str(payload_type.len(), MAX_DSSE_PAYLOAD_TYPE_BYTES, "DSSE payloadType bytes", Some("DSSE payloadType cannot be empty"))?;
    check_limit(payload.len(), MAX_DSSE_PAYLOAD_BYTES, "DSSE payload bytes")?;
    let pae = dsse_pae(&payload_type, payload);
    let sig = sign_bytes(sk, &pae, DSSE_ML_DSA_65_CONTEXT, deterministic)?;
    let entry = DsseSignature { keyid: sk.key_id().to_hex(), sig: BASE64_STANDARD.encode(sig.as_slice()) };
    Ok(Self { payload_type, payload: BASE64_STANDARD.encode(payload), signatures: vec![entry] })
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign(sk: &MlDsa65SecretKey, payload_type: impl Into<String>, payload: &[u8]) -> Result<Self, IntegrityError> {
    Self::sign_with(sk, payload_type.into(), payload, false)
  }

  pub fn sign_deterministic(sk: &MlDsa65SecretKey, payload_type: impl Into<String>, payload: &[u8]) -> Result<Self, IntegrityError> {
    Self::sign_with(sk, payload_type.into(), payload, true)
  }

  fn sign_statement_with<P: Serialize>(sk: &MlDsa65SecretKey, statement: &InTotoStatement<P>, deterministic: bool) -> Result<Self, IntegrityError> {
    statement.validate()?;
    let payload = serde_json::to_vec(statement).map_err(ser_err)?;
    Self::sign_with(sk, IN_TOTO_PAYLOAD_TYPE.to_owned(), &payload, deterministic)
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign_statement<P: Serialize>(sk: &MlDsa65SecretKey, statement: &InTotoStatement<P>) -> Result<Self, IntegrityError> {
    Self::sign_statement_with(sk, statement, false)
  }

  pub fn sign_statement_deterministic<P: Serialize>(sk: &MlDsa65SecretKey, statement: &InTotoStatement<P>) -> Result<Self, IntegrityError> {
    Self::sign_statement_with(sk, statement, true)
  }

  fn validate_bounds(&self) -> Result<(), IntegrityError> {
    check_bounded_str(self.payload_type.len(), MAX_DSSE_PAYLOAD_TYPE_BYTES, "DSSE payloadType bytes", Some("DSSE payloadType cannot be empty"))?;
    check_limit(self.signatures.len(), MAX_DSSE_SIGNATURES, "DSSE signatures")?;
    check_limit(self.payload.len(), MAX_DSSE_PAYLOAD_B64_BYTES, "DSSE payload bytes")?;
    for s in &self.signatures {
      check_limit(s.keyid.len(), MAX_DSSE_KEYID_BYTES, "DSSE keyid bytes")?;
      if !s.keyid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(IntegrityError::InvalidHex("DSSE signature keyid must be ASCII hex".into()));
      }
      check_limit(s.sig.len(), MAX_DSSE_SIG_B64_BYTES, "DSSE signature bytes")?;
    }
    Ok(())
  }

  pub fn to_json(&self) -> Result<String, IntegrityError> {
    self.validate_bounds()?;
    let json = serde_json::to_string(self).map_err(ser_err)?;
    check_limit(json.len(), MAX_DSSE_ENVELOPE_BYTES, "DSSE envelope bytes")?;
    Ok(json)
  }

  pub fn from_json(json: &str) -> Result<Self, IntegrityError> {
    check_limit(json.len(), MAX_DSSE_ENVELOPE_BYTES, "DSSE envelope bytes")?;
    let env: Self = serde_json::from_str(json).map_err(ser_err)?;
    env.validate_bounds()?;
    let _ = env.decode_payload()?;
    Ok(env)
  }

  pub fn decode_payload(&self) -> Result<Vec<u8>, IntegrityError> {
    check_limit(self.payload.len(), MAX_DSSE_PAYLOAD_B64_BYTES, "DSSE payload bytes")?;
    let decoded = BASE64_STANDARD.decode(&self.payload).map_err(|e| ser_err(format!("invalid DSSE payload base64: {e}")))?;
    check_limit(decoded.len(), MAX_DSSE_PAYLOAD_BYTES, "DSSE payload bytes")?;
    Ok(decoded)
  }

  fn decode_statement_bytes<P: DeserializeOwned>(payload_type: &str, payload: &[u8]) -> Result<InTotoStatement<P>, IntegrityError> {
    if payload_type != IN_TOTO_PAYLOAD_TYPE {
      return Err(ser_err(format!("unexpected DSSE payloadType {payload_type:?} (expected {IN_TOTO_PAYLOAD_TYPE:?})")));
    }
    let stmt: InTotoStatement<P> = serde_json::from_slice(payload).map_err(ser_err)?;
    stmt.validate()?;
    Ok(stmt)
  }

  fn decode_typed_statement_bytes<P: InTotoPredicate + DeserializeOwned>(payload_type: &str, payload: &[u8]) -> Result<InTotoStatement<P>, IntegrityError> {
    let stmt: InTotoStatement<P> = Self::decode_statement_bytes(payload_type, payload)?;
    if stmt.predicate_type != P::PREDICATE_TYPE {
      return Err(ser_err(format!("unexpected in-toto predicateType {:?} (expected {:?})", stmt.predicate_type, P::PREDICATE_TYPE)));
    }
    stmt.predicate.validate()?;
    Ok(stmt)
  }

  pub fn decode_statement<P: DeserializeOwned>(&self) -> Result<InTotoStatement<P>, IntegrityError> {
    if self.payload_type != IN_TOTO_PAYLOAD_TYPE {
      return Err(ser_err(format!("unexpected DSSE payloadType {:?} (expected {IN_TOTO_PAYLOAD_TYPE:?})", self.payload_type)));
    }
    let bytes = self.decode_payload()?;
    Self::decode_statement_bytes(&self.payload_type, &bytes)
  }

  pub fn decode_typed_statement<P: InTotoPredicate + DeserializeOwned>(&self) -> Result<InTotoStatement<P>, IntegrityError> {
    if self.payload_type != IN_TOTO_PAYLOAD_TYPE {
      return Err(ser_err(format!("unexpected DSSE payloadType {:?} (expected {IN_TOTO_PAYLOAD_TYPE:?})", self.payload_type)));
    }
    let bytes = self.decode_payload()?;
    Self::decode_typed_statement_bytes(&self.payload_type, &bytes)
  }

  fn digest_parts(payload_type: &str, payload: &[u8]) -> Blake3Hash {
    let mut h = StackBlake3Hasher::<512>::new();
    h.update(DSSE_ENVELOPE_DIGEST_DOMAIN);
    h.update_len_prefixed(payload_type.as_bytes());
    h.update_len_prefixed(payload);
    h.finalize()
  }

  /// Computes a canonical domain-separated BLAKE3 digest over `payloadType` and decoded `payload` bytes.
  /// Unverified `signatures` are excluded so signature list mutations cannot cause digest malleability.
  pub fn digest(&self) -> Result<Blake3Hash, IntegrityError> {
    self.validate_bounds()?;
    let payload = self.decode_payload()?;
    Ok(Self::digest_parts(&self.payload_type, &payload))
  }

  fn decode_signature(sig_b64: &str) -> Result<MlDsa65Signature, IntegrityError> {
    check_limit(sig_b64.len(), MAX_DSSE_SIG_B64_BYTES, "DSSE signature bytes")?;
    let raw = BASE64_STANDARD.decode(sig_b64).map_err(|e| ser_err(format!("invalid DSSE signature base64: {e}")))?;
    MlDsa65Signature::try_from_slice(&raw)
  }

  fn verify_signatures<'a>(&self, mut resolve: impl FnMut(&Blake3Hash) -> Result<&'a MlDsa65PublicKey, IntegrityError>, collapse_err: bool) -> Result<(Blake3Hash, Vec<u8>), IntegrityError> {
    self.validate_bounds()?;
    if self.signatures.is_empty() {
      return Err(IntegrityError::VerificationFailed);
    }
    let payload = self.decode_payload()?;
    let pae = dsse_pae(&self.payload_type, &payload);
    let mut first_err: Option<IntegrityError> = None;
    for s in &self.signatures {
      let mut step = || -> Result<Blake3Hash, IntegrityError> {
        let kid = Blake3Hash::from_hex(&s.keyid)?;
        let pk = resolve(&kid)?;
        let sig = Self::decode_signature(&s.sig)?;
        pk.verify_strict(&pae, &sig, DSSE_ML_DSA_65_CONTEXT)?;
        Ok(kid)
      };
      match step() {
        Ok(kid) => return Ok((kid, payload)),
        Err(e) => {
          let _ = first_err.get_or_insert(e);
        }
      }
    }
    Err(if collapse_err { IntegrityError::VerificationFailed } else { first_err.unwrap_or(IntegrityError::VerificationFailed) })
  }

  pub fn verify_with_key(&self, pk: &MlDsa65PublicKey) -> Result<Vec<u8>, IntegrityError> {
    let target_id = pk.key_id();
    self.verify_signatures(|kid| (*kid == target_id).then_some(pk).ok_or(IntegrityError::VerificationFailed), true).map(|(_, payload)| payload)
  }

  pub fn verify_with_trust_store_for_role(&self, store: &TrustStore, required_role: KeyRoles) -> Result<(Blake3Hash, Vec<u8>), IntegrityError> {
    self.verify_with_trust_store_for_role_at(store, required_role, current_unix_secs("verify_with_trust_store_for_role_at")?)
  }

  pub fn verify_with_trust_store_for_role_at(&self, store: &TrustStore, required_role: KeyRoles, now_unix_secs: u64) -> Result<(Blake3Hash, Vec<u8>), IntegrityError> {
    self.verify_signatures(|kid| store.resolve_key_for_role_at(kid, required_role, now_unix_secs), false)
  }
}

/// in-toto Attestation Framework v1 ResourceDescriptor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResourceDescriptor {
  pub name: Option<String>,
  pub uri: Option<String>,
  pub digest: BTreeMap<String, String>,
  pub download_location: Option<String>,
  pub media_type: Option<String>,
  pub content: Option<String>,
  pub annotations: Option<BTreeMap<String, serde_json::Value>>,
}

impl Serialize for ResourceDescriptor {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    if serializer.is_human_readable() {
      #[derive(Serialize)]
      #[serde(rename_all = "camelCase")]
      struct Human<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        name: &'a Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        uri: &'a Option<String>,
        #[serde(skip_serializing_if = "BTreeMap::is_empty")]
        digest: &'a BTreeMap<String, String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        download_location: &'a Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        media_type: &'a Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        content: &'a Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        annotations: &'a Option<BTreeMap<String, serde_json::Value>>,
      }
      Human { name: &self.name, uri: &self.uri, digest: &self.digest, download_location: &self.download_location, media_type: &self.media_type, content: &self.content, annotations: &self.annotations }
        .serialize(serializer)
    } else {
      #[derive(Serialize)]
      struct Binary<'a> {
        name: &'a Option<String>,
        uri: &'a Option<String>,
        digest: &'a BTreeMap<String, String>,
        download_location: &'a Option<String>,
        media_type: &'a Option<String>,
        content: &'a Option<String>,
        #[serde(with = "binary_json::opt_map")]
        annotations: &'a Option<BTreeMap<String, serde_json::Value>>,
      }
      Binary {
        name: &self.name,
        uri: &self.uri,
        digest: &self.digest,
        download_location: &self.download_location,
        media_type: &self.media_type,
        content: &self.content,
        annotations: &self.annotations,
      }
      .serialize(serializer)
    }
  }
}

impl<'de> Deserialize<'de> for ResourceDescriptor {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    if deserializer.is_human_readable() {
      #[derive(Deserialize)]
      #[serde(rename_all = "camelCase")]
      struct Human {
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        uri: Option<String>,
        #[serde(default)]
        digest: BTreeMap<String, String>,
        #[serde(default)]
        download_location: Option<String>,
        #[serde(default)]
        media_type: Option<String>,
        #[serde(default)]
        content: Option<String>,
        #[serde(default)]
        annotations: Option<BTreeMap<String, serde_json::Value>>,
      }
      let h = Human::deserialize(deserializer)?;
      Ok(Self { name: h.name, uri: h.uri, digest: h.digest, download_location: h.download_location, media_type: h.media_type, content: h.content, annotations: h.annotations })
    } else {
      #[derive(Deserialize)]
      struct Binary {
        name: Option<String>,
        uri: Option<String>,
        digest: BTreeMap<String, String>,
        download_location: Option<String>,
        media_type: Option<String>,
        content: Option<String>,
        #[serde(with = "binary_json::opt_map")]
        annotations: Option<BTreeMap<String, serde_json::Value>>,
      }
      let b = Binary::deserialize(deserializer)?;
      Ok(Self { name: b.name, uri: b.uri, digest: b.digest, download_location: b.download_location, media_type: b.media_type, content: b.content, annotations: b.annotations })
    }
  }
}

impl ResourceDescriptor {
  pub fn with_blake3(name: impl Into<String>, digest: Blake3Hash) -> Self {
    let mut map = BTreeMap::new();
    map.insert("blake3".to_owned(), digest.to_hex());
    Self { name: Some(name.into()), digest: map, ..Self::default() }
  }

  fn validate_present_digests(&self) -> Result<(), IntegrityError> {
    check_limit(self.digest.len(), MAX_IN_TOTO_DIGESTS_PER_SUBJECT, "in-toto subject digests")?;
    for (alg, hex) in &self.digest {
      check_bounded_str(alg.len(), MAX_IN_TOTO_DIGEST_ALG_BYTES, "in-toto digest algorithm bytes", Some("in-toto digest algorithm cannot be empty"))?;
      if !matches!(alg.as_bytes(), [first, rest @ ..] if first.is_ascii_lowercase() && rest.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))) {
        return Err(ser_err(format!("invalid in-toto digest algorithm {alg:?}")));
      }
      if hex.is_empty() {
        return Err(IntegrityError::InvalidHex(format!("empty {alg} subject digest hex")));
      }
      check_limit(hex.len(), MAX_IN_TOTO_DIGEST_HEX_BYTES, "in-toto digest hex bytes")?;
      if !is_valid_lowercase_hex(hex) {
        return Err(IntegrityError::InvalidHex(format!("invalid {alg} subject digest hex: must be even-length lowercase hex")));
      }
      let expected = match alg.as_str() {
        "blake3" | "sha256" if hex.len() != 64 => Some("64"),
        "sha384" if hex.len() != 96 => Some("96"),
        "sha512" if hex.len() != 128 => Some("128"),
        "gitCommit" | "gitTree" | "gitBlob" | "gitTag" if !matches!(hex.len(), 40 | 64) => Some("40 or 64"),
        _ => None,
      };
      if let Some(exp) = expected {
        return Err(IntegrityError::InvalidHex(format!("invalid {alg} subject digest hex: expected {exp} hex chars, got {}", hex.len())));
      }
    }
    Ok(())
  }

  fn validate_optional_fields(&self) -> Result<bool, IntegrityError> {
    if let Some(name) = self.name.as_deref() {
      check_limit(name.len(), MAX_IN_TOTO_DESCRIPTOR_URI_BYTES, "in-toto descriptor name bytes")?;
    }
    if let Some(uri) = self.uri.as_deref() {
      check_limit(uri.len(), MAX_IN_TOTO_DESCRIPTOR_URI_BYTES, "in-toto descriptor uri bytes")?;
    }
    if let Some(dl) = self.download_location.as_deref() {
      check_bounded_str(dl.len(), MAX_IN_TOTO_DESCRIPTOR_URI_BYTES, "in-toto descriptor downloadLocation bytes", Some("in-toto descriptor downloadLocation cannot be empty"))?;
    }
    if let Some(mt) = self.media_type.as_deref() {
      check_limit(mt.len(), MAX_DSSE_PAYLOAD_TYPE_BYTES, "in-toto descriptor mediaType bytes")?;
    }
    let has_content = if let Some(b64) = self.content.as_deref() {
      check_limit(b64.len(), MAX_IN_TOTO_DESCRIPTOR_CONTENT_B64_BYTES, "in-toto descriptor content bytes")?;
      let decoded = BASE64_STANDARD.decode(b64).map_err(|e| ser_err(format!("invalid in-toto descriptor content base64: {e}")))?;
      check_limit(decoded.len(), MAX_IN_TOTO_DESCRIPTOR_CONTENT_BYTES, "in-toto descriptor content bytes")?;
      !decoded.is_empty()
    } else {
      false
    };
    if let Some(annotations) = &self.annotations {
      check_limit(annotations.len(), MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS, "in-toto descriptor annotations")?;
      for key in annotations.keys() {
        check_bounded_str(key.len(), MAX_IN_TOTO_DESCRIPTOR_ANNOTATION_KEY_BYTES, "in-toto descriptor annotation key bytes", Some("in-toto descriptor annotation key cannot be empty"))?;
      }
      let encoded = serde_json::to_vec(annotations).map_err(ser_err)?;
      check_limit(encoded.len(), MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS_BYTES, "in-toto descriptor annotations bytes")?;
    }
    Ok(has_content)
  }

  /// Validates non-empty digest map, count bounds, algorithm keys (lowercase ASCII start with
  /// ASCII alphanumeric, `-`, or `_` for in-toto v1 camelCase names), lowercase hex values, and
  /// exact lengths for known algorithms (`blake3`, `sha256`, `sha384`, `sha512`, `gitCommit`,
  /// `gitTree`, `gitBlob`, `gitTag`).
  pub fn validate_digests(&self) -> Result<(), IntegrityError> {
    if self.digest.is_empty() {
      return Err(ser_err("in-toto resource descriptor must contain at least one digest"));
    }
    self.validate_present_digests()
  }

  /// Validates a general in-toto v1 `ResourceDescriptor`, requiring at least one of non-empty
  /// `uri`, non-empty `digest`, or valid non-empty base64 `content`, while validating all present
  /// digests, optional fields, and size/count bounds.
  pub fn validate_descriptor(&self) -> Result<(), IntegrityError> {
    self.validate_present_digests()?;
    let has_content = self.validate_optional_fields()?;
    let has_uri = self.uri.as_deref().is_some_and(|u| !u.is_empty());
    let has_digest = !self.digest.is_empty();
    if !(has_uri || has_digest || has_content) {
      return Err(ser_err("in-toto resource descriptor must contain at least one of uri, digest, or content"));
    }
    Ok(())
  }

  fn verify_blake3_validated(&self, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    let hex = self.digest.get("blake3").ok_or_else(|| ser_err("in-toto subject missing blake3 digest"))?;
    let expected = Blake3Hash::from_bytes(decode_hex_array::<32>(hex).map_err(|e| IntegrityError::InvalidHex(format!("invalid blake3 subject digest hex: {e}")))?);
    let actual = blake3_hash(artifact_bytes);
    check_digest(self.name.as_deref().unwrap_or("in-toto subject"), expected, actual)
  }

  /// Validates all digests on this descriptor and verifies its `blake3` digest against `artifact_bytes`.
  pub fn verify_blake3(&self, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    self.validate_digests()?;
    self.verify_blake3_validated(artifact_bytes)
  }
}

/// Typed in-toto statement predicate contract.
pub trait InTotoPredicate {
  const PREDICATE_TYPE: &'static str;
  fn validate(&self) -> Result<(), IntegrityError>;
}

/// in-toto Attestation Statement v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InTotoStatement<P> {
  #[serde(rename = "_type")]
  pub statement_type: String,
  pub subject: Vec<ResourceDescriptor>,
  pub predicate_type: String,
  pub predicate: P,
}

impl<P> InTotoStatement<P> {
  pub fn new(subject: Vec<ResourceDescriptor>, predicate_type: impl Into<String>, predicate: P) -> Self {
    Self { statement_type: IN_TOTO_STATEMENT_V1_TYPE.to_owned(), subject, predicate_type: predicate_type.into(), predicate }
  }

  pub fn validate(&self) -> Result<(), IntegrityError> {
    if self.statement_type != IN_TOTO_STATEMENT_V1_TYPE {
      return Err(ser_err(format!("unsupported in-toto statement _type {:?} (expected {IN_TOTO_STATEMENT_V1_TYPE:?})", self.statement_type)));
    }
    if self.subject.is_empty() {
      return Err(ser_err("in-toto statement must contain at least one subject"));
    }
    check_limit(self.subject.len(), MAX_IN_TOTO_SUBJECTS, "in-toto statement subjects")?;
    check_bounded_str(self.predicate_type.len(), MAX_DSSE_PAYLOAD_TYPE_BYTES, "in-toto predicateType bytes", Some("in-toto predicateType cannot be empty"))?;
    let mut seen_names = FxHashSet::default();
    for s in &self.subject {
      if let Some(name) = s.name.as_deref() {
        if name.is_empty() {
          return Err(ser_err("in-toto subject name cannot be empty"));
        }
        if !seen_names.insert(name) {
          return Err(ser_err(format!("duplicate in-toto subject name {name:?}")));
        }
      }
      s.validate_digests()?;
      let _ = s.validate_optional_fields()?;
    }
    Ok(())
  }

  fn verify_subject_blake3_validated(&self, subject_name: Option<&str>, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    let target = match subject_name {
      Some(name) => self.subject.iter().find(|s| s.name.as_deref() == Some(name)).ok_or_else(|| ser_err(format!("in-toto subject {name:?} not found")))?,
      None => {
        if self.subject.len() != 1 {
          return Err(ser_err(format!("in-toto statement has {} subjects; explicit subject_name is required", self.subject.len())));
        }
        &self.subject[0]
      }
    };
    target.verify_blake3_validated(artifact_bytes)
  }

  /// Validates the statement and verifies that the matching subject's `blake3` digest equals `blake3_hash(artifact_bytes)`.
  pub fn verify_subject_blake3(&self, subject_name: Option<&str>, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    self.validate()?;
    self.verify_subject_blake3_validated(subject_name, artifact_bytes)
  }
}

/// SLSA Provenance v1.0 `buildDefinition`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlsaBuildDefinition {
  pub build_type: String,
  pub external_parameters: serde_json::Value,
  pub internal_parameters: Option<serde_json::Value>,
  pub resolved_dependencies: Vec<ResourceDescriptor>,
}

impl Serialize for SlsaBuildDefinition {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    if serializer.is_human_readable() {
      #[derive(Serialize)]
      #[serde(rename_all = "camelCase")]
      struct Human<'a> {
        build_type: &'a str,
        external_parameters: &'a serde_json::Value,
        #[serde(skip_serializing_if = "Option::is_none")]
        internal_parameters: &'a Option<serde_json::Value>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        resolved_dependencies: &'a Vec<ResourceDescriptor>,
      }
      Human { build_type: &self.build_type, external_parameters: &self.external_parameters, internal_parameters: &self.internal_parameters, resolved_dependencies: &self.resolved_dependencies }
        .serialize(serializer)
    } else {
      #[derive(Serialize)]
      struct Binary<'a> {
        build_type: &'a str,
        #[serde(with = "binary_json::value")]
        external_parameters: &'a serde_json::Value,
        #[serde(with = "binary_json::opt_value")]
        internal_parameters: &'a Option<serde_json::Value>,
        resolved_dependencies: &'a Vec<ResourceDescriptor>,
      }
      Binary { build_type: &self.build_type, external_parameters: &self.external_parameters, internal_parameters: &self.internal_parameters, resolved_dependencies: &self.resolved_dependencies }
        .serialize(serializer)
    }
  }
}

impl<'de> Deserialize<'de> for SlsaBuildDefinition {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    if deserializer.is_human_readable() {
      #[derive(Deserialize)]
      #[serde(rename_all = "camelCase")]
      struct Human {
        build_type: String,
        #[serde(default)]
        external_parameters: serde_json::Value,
        #[serde(default)]
        internal_parameters: Option<serde_json::Value>,
        #[serde(default)]
        resolved_dependencies: Vec<ResourceDescriptor>,
      }
      let h = Human::deserialize(deserializer)?;
      Ok(Self { build_type: h.build_type, external_parameters: h.external_parameters, internal_parameters: h.internal_parameters, resolved_dependencies: h.resolved_dependencies })
    } else {
      #[derive(Deserialize)]
      struct Binary {
        build_type: String,
        #[serde(with = "binary_json::value")]
        external_parameters: serde_json::Value,
        #[serde(with = "binary_json::opt_value")]
        internal_parameters: Option<serde_json::Value>,
        resolved_dependencies: Vec<ResourceDescriptor>,
      }
      let b = Binary::deserialize(deserializer)?;
      Ok(Self { build_type: b.build_type, external_parameters: b.external_parameters, internal_parameters: b.internal_parameters, resolved_dependencies: b.resolved_dependencies })
    }
  }
}

/// SLSA Provenance v1.0 `runDetails.builder`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlsaBuilder {
  pub id: String,
  pub version: BTreeMap<String, String>,
  pub builder_dependencies: Vec<ResourceDescriptor>,
}

impl Serialize for SlsaBuilder {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    if serializer.is_human_readable() {
      #[derive(Serialize)]
      #[serde(rename_all = "camelCase")]
      struct Human<'a> {
        id: &'a str,
        #[serde(skip_serializing_if = "BTreeMap::is_empty")]
        version: &'a BTreeMap<String, String>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        builder_dependencies: &'a Vec<ResourceDescriptor>,
      }
      Human { id: &self.id, version: &self.version, builder_dependencies: &self.builder_dependencies }.serialize(serializer)
    } else {
      (&self.id, &self.version, &self.builder_dependencies).serialize(serializer)
    }
  }
}

impl<'de> Deserialize<'de> for SlsaBuilder {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    if deserializer.is_human_readable() {
      #[derive(Deserialize)]
      #[serde(rename_all = "camelCase")]
      struct Human {
        id: String,
        #[serde(default)]
        version: BTreeMap<String, String>,
        #[serde(default)]
        builder_dependencies: Vec<ResourceDescriptor>,
      }
      let h = Human::deserialize(deserializer)?;
      Ok(Self { id: h.id, version: h.version, builder_dependencies: h.builder_dependencies })
    } else {
      let (id, version, builder_dependencies) = <(String, BTreeMap<String, String>, Vec<ResourceDescriptor>)>::deserialize(deserializer)?;
      Ok(Self { id, version, builder_dependencies })
    }
  }
}

/// SLSA Provenance v1.0 `runDetails.metadata`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlsaBuildMetadata {
  pub invocation_id: Option<String>,
  pub started_on: Option<String>,
  pub finished_on: Option<String>,
}

impl Serialize for SlsaBuildMetadata {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    if serializer.is_human_readable() {
      #[derive(Serialize)]
      #[serde(rename_all = "camelCase")]
      struct Human<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        invocation_id: &'a Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        started_on: &'a Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        finished_on: &'a Option<String>,
      }
      Human { invocation_id: &self.invocation_id, started_on: &self.started_on, finished_on: &self.finished_on }.serialize(serializer)
    } else {
      (&self.invocation_id, &self.started_on, &self.finished_on).serialize(serializer)
    }
  }
}

impl<'de> Deserialize<'de> for SlsaBuildMetadata {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    if deserializer.is_human_readable() {
      #[derive(Deserialize)]
      #[serde(rename_all = "camelCase")]
      struct Human {
        #[serde(default)]
        invocation_id: Option<String>,
        #[serde(default)]
        started_on: Option<String>,
        #[serde(default)]
        finished_on: Option<String>,
      }
      let h = Human::deserialize(deserializer)?;
      Ok(Self { invocation_id: h.invocation_id, started_on: h.started_on, finished_on: h.finished_on })
    } else {
      let (invocation_id, started_on, finished_on) = <(Option<String>, Option<String>, Option<String>)>::deserialize(deserializer)?;
      Ok(Self { invocation_id, started_on, finished_on })
    }
  }
}

/// SLSA Provenance v1.0 `runDetails`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlsaRunDetails {
  pub builder: SlsaBuilder,
  pub metadata: Option<SlsaBuildMetadata>,
  pub byproducts: Vec<ResourceDescriptor>,
}

impl Serialize for SlsaRunDetails {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    if serializer.is_human_readable() {
      #[derive(Serialize)]
      #[serde(rename_all = "camelCase")]
      struct Human<'a> {
        builder: &'a SlsaBuilder,
        #[serde(skip_serializing_if = "Option::is_none")]
        metadata: &'a Option<SlsaBuildMetadata>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        byproducts: &'a Vec<ResourceDescriptor>,
      }
      Human { builder: &self.builder, metadata: &self.metadata, byproducts: &self.byproducts }.serialize(serializer)
    } else {
      (&self.builder, &self.metadata, &self.byproducts).serialize(serializer)
    }
  }
}

impl<'de> Deserialize<'de> for SlsaRunDetails {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    if deserializer.is_human_readable() {
      #[derive(Deserialize)]
      #[serde(rename_all = "camelCase")]
      struct Human {
        builder: SlsaBuilder,
        #[serde(default)]
        metadata: Option<SlsaBuildMetadata>,
        #[serde(default)]
        byproducts: Vec<ResourceDescriptor>,
      }
      let h = Human::deserialize(deserializer)?;
      Ok(Self { builder: h.builder, metadata: h.metadata, byproducts: h.byproducts })
    } else {
      let (builder, metadata, byproducts) = <(SlsaBuilder, Option<SlsaBuildMetadata>, Vec<ResourceDescriptor>)>::deserialize(deserializer)?;
      Ok(Self { builder, metadata, byproducts })
    }
  }
}

/// SLSA Provenance v1.0 predicate (`https://slsa.dev/provenance/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaProvenanceV1 {
  pub build_definition: SlsaBuildDefinition,
  pub run_details: SlsaRunDetails,
}

impl InTotoPredicate for SlsaProvenanceV1 {
  const PREDICATE_TYPE: &'static str = SLSA_PROVENANCE_V1_PREDICATE_TYPE;

  fn validate(&self) -> Result<(), IntegrityError> {
    check_bounded_str(self.build_definition.build_type.len(), MAX_DSSE_PAYLOAD_TYPE_BYTES, "SLSA buildType bytes", Some("SLSA buildType cannot be empty"))?;
    check_bounded_str(self.run_details.builder.id.len(), MAX_DSSE_PAYLOAD_TYPE_BYTES, "SLSA builder.id bytes", Some("SLSA builder.id cannot be empty"))?;
    check_limit(self.run_details.builder.version.len(), MAX_SLSA_BUILDER_VERSIONS, "SLSA builder.version entries")?;
    for (component, version) in &self.run_details.builder.version {
      check_bounded_str(component.len(), MAX_SLSA_BUILDER_VERSION_KEY_BYTES, "SLSA builder.version key bytes", Some("SLSA builder.version key cannot be empty"))?;
      check_bounded_str(version.len(), MAX_SLSA_BUILDER_VERSION_VALUE_BYTES, "SLSA builder.version value bytes", Some("SLSA builder.version value cannot be empty"))?;
    }
    if let Some(meta) = &self.run_details.metadata {
      if let Some(inv_id) = meta.invocation_id.as_deref() {
        check_bounded_str(inv_id.len(), MAX_SLSA_INVOCATION_ID_BYTES, "SLSA metadata.invocationId bytes", Some("SLSA metadata.invocationId cannot be empty"))?;
      }
      if let Some(started_on) = meta.started_on.as_deref() {
        validate_rfc3339_timestamp(started_on, "SLSA metadata.startedOn")?;
      }
      if let Some(finished_on) = meta.finished_on.as_deref() {
        validate_rfc3339_timestamp(finished_on, "SLSA metadata.finishedOn")?;
      }
    }
    check_limit(self.build_definition.resolved_dependencies.len(), MAX_IN_TOTO_SUBJECTS, "SLSA resolvedDependencies")?;
    self.build_definition.resolved_dependencies.iter().try_for_each(ResourceDescriptor::validate_descriptor)?;
    check_limit(self.run_details.builder.builder_dependencies.len(), MAX_IN_TOTO_SUBJECTS, "SLSA builderDependencies")?;
    self.run_details.builder.builder_dependencies.iter().try_for_each(ResourceDescriptor::validate_descriptor)?;
    check_limit(self.run_details.byproducts.len(), MAX_IN_TOTO_SUBJECTS, "SLSA byproducts")?;
    self.run_details.byproducts.iter().try_for_each(ResourceDescriptor::validate_descriptor)?;
    Ok(())
  }
}

impl InTotoStatement<SlsaProvenanceV1> {
  pub fn slsa_v1(subject: Vec<ResourceDescriptor>, provenance: SlsaProvenanceV1) -> Self {
    Self::new(subject, SLSA_PROVENANCE_V1_PREDICATE_TYPE, provenance)
  }
}

fn index_descriptors_by_uri(descriptors: &[ResourceDescriptor]) -> FxHashMap<&str, Vec<&ResourceDescriptor>> {
  let mut by_uri: FxHashMap<&str, Vec<&ResourceDescriptor>> = FxHashMap::default();
  for desc in descriptors {
    if let Some(uri) = desc.uri.as_deref() {
      by_uri.entry(uri).or_default().push(desc);
    }
  }
  by_uri
}

fn verify_pinned_digests(by_uri: &FxHashMap<&str, Vec<&ResourceDescriptor>>, required: &BTreeMap<String, BTreeMap<String, String>>, field_name: &str) -> Result<(), IntegrityError> {
  for (uri, expected_digests) in required {
    if expected_digests.is_empty() {
      return Err(IntegrityError::PolicyViolation(format!("SLSA policy dependency {uri:?} requires at least one pinned digest")));
    }
    for (alg, expected_hex) in expected_digests {
      if !is_valid_lowercase_hex(expected_hex) {
        return Err(IntegrityError::PolicyViolation(format!("SLSA policy digest for {uri:?} ({alg}) must be non-empty even-length lowercase hex")));
      }
    }
    let Some(descriptors) = by_uri.get(uri.as_str()) else {
      return Err(IntegrityError::PolicyViolation(format!("SLSA {field_name} missing required dependency URI {uri:?}")));
    };
    let matched = !descriptors.is_empty()
      && descriptors
        .iter()
        .all(|desc| expected_digests.iter().all(|(alg, expected_hex)| desc.digest.get(alg).is_some_and(|actual_hex| constant_time_eq_bytes(actual_hex.as_bytes(), expected_hex.as_bytes()))));
    if !matched {
      return Err(IntegrityError::PolicyViolation(format!("SLSA {field_name} digest mismatch for URI {uri:?}")));
    }
  }
  Ok(())
}

/// Exact-match policy for verifying SLSA Provenance v1.0 attestations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SlsaProvenancePolicy {
  pub allowed_builders: FxHashSet<String>,
  pub allowed_build_types: FxHashSet<String>,
  pub allow_any_builder: bool,
  pub allow_any_build_type: bool,
  pub required_source_uris: FxHashSet<String>,
  pub required_external_parameters: BTreeMap<String, serde_json::Value>,
  pub required_dependency_digests: BTreeMap<String, BTreeMap<String, String>>,
  pub required_builder_versions: BTreeMap<String, String>,
  pub required_builder_dependencies: BTreeMap<String, BTreeMap<String, String>>,
}

impl SlsaProvenancePolicy {
  pub fn new() -> Self {
    Self::default()
  }

  pub fn allow_builder(mut self, id: impl Into<String>) -> Self {
    (self.allowed_builders.insert(id.into()), self).1
  }
  pub fn allow_build_type(mut self, build_type: impl Into<String>) -> Self {
    (self.allowed_build_types.insert(build_type.into()), self).1
  }
  pub fn allow_any_builder(mut self) -> Self {
    self.allow_any_builder = true;
    self
  }
  pub fn allow_any_build_type(mut self) -> Self {
    self.allow_any_build_type = true;
    self
  }
  pub fn require_source_uri(mut self, uri: impl Into<String>) -> Self {
    (self.required_source_uris.insert(uri.into()), self).1
  }
  pub fn require_external_parameter(mut self, key: impl Into<String>, value: serde_json::Value) -> Self {
    (self.required_external_parameters.insert(key.into(), value), self).1
  }
  pub fn require_dependency_digest(mut self, uri: impl Into<String>, algorithm: impl Into<String>, hex_digest: impl Into<String>) -> Self {
    (self.required_dependency_digests.entry(uri.into()).or_default().insert(algorithm.into(), hex_digest.into()), self).1
  }
  pub fn require_builder_version(mut self, component: impl Into<String>, version: impl Into<String>) -> Self {
    (self.required_builder_versions.insert(component.into(), version.into()), self).1
  }
  pub fn require_builder_dependency_digest(mut self, uri: impl Into<String>, algorithm: impl Into<String>, hex_digest: impl Into<String>) -> Self {
    (self.required_builder_dependencies.entry(uri.into()).or_default().insert(algorithm.into(), hex_digest.into()), self).1
  }

  fn verify_validated(&self, provenance: &SlsaProvenanceV1) -> Result<(), IntegrityError> {
    if !self.allow_any_builder {
      if self.allowed_builders.is_empty() {
        return Err(IntegrityError::PolicyViolation("SLSA policy requires at least one allowed builder or explicit allow_any_builder".into()));
      }
      if !self.allowed_builders.contains(&provenance.run_details.builder.id) {
        return Err(IntegrityError::PolicyViolation(format!("SLSA builder.id {:?} is not allowed", provenance.run_details.builder.id)));
      }
    }
    if !self.allow_any_build_type {
      if self.allowed_build_types.is_empty() {
        return Err(IntegrityError::PolicyViolation("SLSA policy requires at least one allowed buildType or explicit allow_any_build_type".into()));
      }
      if !self.allowed_build_types.contains(&provenance.build_definition.build_type) {
        return Err(IntegrityError::PolicyViolation(format!("SLSA buildType {:?} is not allowed", provenance.build_definition.build_type)));
      }
    }
    for (component, expected_version) in &self.required_builder_versions {
      match provenance.run_details.builder.version.get(component) {
        Some(actual) if actual == expected_version => {}
        Some(actual) => {
          return Err(IntegrityError::PolicyViolation(format!("SLSA builder.version[{component:?}] mismatch: expected {expected_version:?}, got {actual:?}")));
        }
        None => {
          return Err(IntegrityError::PolicyViolation(format!("SLSA builder.version missing required component {component:?}")));
        }
      }
    }
    if !self.required_source_uris.is_empty() || !self.required_dependency_digests.is_empty() {
      let deps_by_uri = index_descriptors_by_uri(&provenance.build_definition.resolved_dependencies);
      for uri in &self.required_source_uris {
        if !deps_by_uri.contains_key(uri.as_str()) {
          return Err(IntegrityError::PolicyViolation(format!("SLSA resolvedDependencies missing required source URI {uri:?}")));
        }
      }
      verify_pinned_digests(&deps_by_uri, &self.required_dependency_digests, "resolvedDependencies")?;
    }
    if !self.required_builder_dependencies.is_empty() {
      let builder_deps_by_uri = index_descriptors_by_uri(&provenance.run_details.builder.builder_dependencies);
      verify_pinned_digests(&builder_deps_by_uri, &self.required_builder_dependencies, "builderDependencies")?;
    }
    if !self.required_external_parameters.is_empty() {
      let Some(ext_map) = provenance.build_definition.external_parameters.as_object() else {
        return Err(IntegrityError::PolicyViolation("SLSA externalParameters must be a JSON object".into()));
      };
      for (key, expected) in &self.required_external_parameters {
        if ext_map.get(key) != Some(expected) {
          return Err(IntegrityError::PolicyViolation(format!("SLSA externalParameters[{key:?}] does not match policy")));
        }
      }
    }
    Ok(())
  }

  pub fn verify(&self, provenance: &SlsaProvenanceV1) -> Result<(), IntegrityError> {
    provenance.validate()?;
    self.verify_validated(provenance)
  }
}

fn verify_slsa_provenance_v1_with_payload(
  envelope: &DsseEnvelope, store: &TrustStore, required_role: KeyRoles, now_unix_secs: u64, subject_name: Option<&str>, artifact_bytes: &[u8], policy: &SlsaProvenancePolicy,
) -> Result<(Blake3Hash, Vec<u8>, InTotoStatement<SlsaProvenanceV1>), IntegrityError> {
  let (signer_id, payload) = envelope.verify_with_trust_store_for_role_at(store, required_role, now_unix_secs)?;
  let stmt = DsseEnvelope::decode_typed_statement_bytes::<SlsaProvenanceV1>(&envelope.payload_type, &payload)?;
  stmt.verify_subject_blake3_validated(subject_name, artifact_bytes)?;
  policy.verify_validated(&stmt.predicate)?;
  Ok((signer_id, payload, stmt))
}

/// Verifies a DSSE-wrapped SLSA Provenance v1.0 attestation against `store`, `artifact_bytes`, and `policy` at `now_unix_secs`.
pub fn verify_slsa_provenance_v1_at(
  envelope: &DsseEnvelope, store: &TrustStore, required_role: KeyRoles, now_unix_secs: u64, subject_name: Option<&str>, artifact_bytes: &[u8], policy: &SlsaProvenancePolicy,
) -> Result<(Blake3Hash, InTotoStatement<SlsaProvenanceV1>), IntegrityError> {
  let (signer_id, _, stmt) = verify_slsa_provenance_v1_with_payload(envelope, store, required_role, now_unix_secs, subject_name, artifact_bytes, policy)?;
  Ok((signer_id, stmt))
}

/// Verifies a DSSE-wrapped SLSA Provenance v1.0 attestation at the current system wall clock.
pub fn verify_slsa_provenance_v1(
  envelope: &DsseEnvelope, store: &TrustStore, required_role: KeyRoles, subject_name: Option<&str>, artifact_bytes: &[u8], policy: &SlsaProvenancePolicy,
) -> Result<(Blake3Hash, InTotoStatement<SlsaProvenanceV1>), IntegrityError> {
  verify_slsa_provenance_v1_at(envelope, store, required_role, current_unix_secs("verify_slsa_provenance_v1_at")?, subject_name, artifact_bytes, policy)
}

/// Verifies a [`DsseEnvelope`] against `store` for `required_role` at `now_unix_secs`
/// and anchors its canonical BLAKE3 digest into `ledger` under [`DSSE_ATTESTATION_LEDGER_KIND`].
#[cfg(feature = "ledger")]
pub fn anchor_verified_dsse_envelope<'a>(
  ledger: &'a mut crate::ledger::IntegrityLedger, envelope: &DsseEnvelope, store: &TrustStore, required_role: KeyRoles, now_unix_secs: u64,
) -> Result<(Blake3Hash, &'a crate::ledger::LedgerEntry), IntegrityError> {
  let (signer_id, payload) = envelope.verify_with_trust_store_for_role_at(store, required_role, now_unix_secs)?;
  let digest = DsseEnvelope::digest_parts(&envelope.payload_type, &payload);
  let entry = ledger.append(DSSE_ATTESTATION_LEDGER_KIND, digest)?;
  Ok((signer_id, entry))
}

/// Verifies a DSSE-wrapped SLSA Provenance v1.0 attestation against `store`, `artifact_bytes`, and `policy`,
/// and anchors its canonical envelope digest into `ledger` under [`DSSE_ATTESTATION_LEDGER_KIND`].
#[cfg(feature = "ledger")]
#[allow(clippy::too_many_arguments)]
pub fn anchor_verified_slsa_provenance<'a>(
  ledger: &'a mut crate::ledger::IntegrityLedger, envelope: &DsseEnvelope, store: &TrustStore, required_role: KeyRoles, now_unix_secs: u64, subject_name: Option<&str>, artifact_bytes: &[u8],
  policy: &SlsaProvenancePolicy,
) -> Result<(Blake3Hash, InTotoStatement<SlsaProvenanceV1>, &'a crate::ledger::LedgerEntry), IntegrityError> {
  let (signer_id, payload, stmt) = verify_slsa_provenance_v1_with_payload(envelope, store, required_role, now_unix_secs, subject_name, artifact_bytes, policy)?;
  let digest = DsseEnvelope::digest_parts(&envelope.payload_type, &payload);
  let entry = ledger.append(DSSE_ATTESTATION_LEDGER_KIND, digest)?;
  Ok((signer_id, stmt, entry))
}
