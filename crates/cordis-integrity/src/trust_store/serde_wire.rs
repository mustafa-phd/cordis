use super::*;
use crate::error::sorted_seq_seed;
use crate::pqc::MlDsa65Signature;
use serde::de;
use serde::ser::SerializeSeq;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy)]
struct SignerNameEntrySeed<'a>(Option<&'a ErrorSlot>);
impl_seq_seed!(
  SignerNameEntrySeed<'_> => (Blake3Hash, String),
  expecting: "trust store signer name entry",
  de: |s, d| d.deserialize_tuple(2, s),
  visit_seq: |s, seq| {
    let id: Blake3Hash = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &s))?;
    let name = seq
      .next_element_seed(bounded_str_seed(MAX_C2SP_SIGNER_NAME_BYTES, "C2SP signer name bytes", Some("C2SP signer name cannot be empty"), s.0))?
      .ok_or_else(|| de::Error::invalid_length(1, &s))?;
    slot_check(s.0, validate_c2sp_signer_name(&name))?;
    Ok((id, name))
  }
);
#[derive(Clone, Copy)]
pub(super) struct CanonicalStrSeed<'a> {
  pub(super) err: Option<&'a ErrorSlot>,
  pub(super) max: usize,
  pub(super) kind: &'static str,
  pub(super) empty_err: &'static str,
  pub(super) label: &'static str,
  pub(super) normalize: fn(&str) -> Result<std::borrow::Cow<'_, str>, IntegrityError>,
}
impl<'de> de::DeserializeSeed<'de> for CanonicalStrSeed<'_> {
  type Value = String;
  fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<String, D::Error> {
    let raw = bounded_str_seed(self.max, self.kind, Some(self.empty_err), self.err).deserialize(d)?;
    let normalized = slot_check(self.err, (self.normalize)(&raw))?;
    if normalized.as_ref() != raw.as_str() {
      return slot_check(self.err, Err(ser_err(format!("non-canonical {} {raw:?}", self.label))));
    }
    Ok(raw)
  }
}
#[derive(Clone, Copy)]
struct PathDelegationSeed<'a>(Option<&'a ErrorSlot>);
impl_seq_seed!(
  PathDelegationSeed<'_> => PathDelegation,
  expecting: "trust store path delegation",
  de: |s, d| d.deserialize_tuple(6, s),
  visit_seq: |s, seq| {
    let name = seq
      .next_element_seed(bounded_str_seed(PathDelegation::MAX_NAME_BYTES, "path delegation name bytes", Some("path delegation name cannot be empty"), s.0))?
      .ok_or_else(|| de::Error::invalid_length(0, &s))?;
    slot_check(s.0, validate_delegation_name(&name))?;
    let role_bits: u8 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &s))?;
    let roles = slot_check(s.0, parse_non_empty_roles(role_bits, "path delegation"))?;
    let key_ids = seq
      .next_element_seed(bounded_seq_seed(PathDelegation::MAX_KEYS, "path delegation keys", s.0, core::marker::PhantomData::<Blake3Hash>))?
      .ok_or_else(|| de::Error::invalid_length(2, &s))?;
    let pattern_seed = CanonicalStrSeed {
      err: s.0,
      max: PathDelegation::MAX_PATH_BYTES,
      kind: "path delegation pattern bytes",
      empty_err: "path delegation pattern cannot be empty",
      label: "path delegation pattern",
      normalize: normalize_path_pattern,
    };
    let path_patterns = seq
      .next_element_seed(bounded_seq_seed(PathDelegation::MAX_PATTERNS, "path delegation patterns", s.0, pattern_seed))?
      .ok_or_else(|| de::Error::invalid_length(3, &s))?;
    let prefix_seed = CanonicalStrSeed {
      err: s.0,
      max: PathDelegation::MAX_HASH_PREFIX_BYTES,
      kind: "path delegation hash prefix bytes",
      empty_err: "path delegation hash prefix cannot be empty",
      label: "path delegation hash prefix",
      normalize: normalize_hash_prefix,
    };
    let path_hash_prefixes = seq
      .next_element_seed(bounded_seq_seed(PathDelegation::MAX_HASH_PREFIXES, "path delegation hash prefixes", s.0, prefix_seed))?
      .ok_or_else(|| de::Error::invalid_length(4, &s))?;
    let terminating: bool = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(5, &s))?;
    let delegation = PathDelegation { name, roles, key_ids, path_patterns, path_hash_prefixes, terminating };
    slot_check(s.0, delegation.validate_canonical())?;
    Ok(delegation)
  }
);
#[derive(Clone, Copy)]
pub(super) struct TrustStoreSeed<'a>(pub(super) Option<&'a ErrorSlot>);
impl_seq_seed!(
  TrustStoreSeed<'_> => TrustStore,
  expecting: "trust store",
  de: |s, d| d.deserialize_tuple(8, s),
  visit_seq: |s, seq| {
    let keys = seq
      .next_element_seed(bounded_seq_seed(TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store keys", s.0, MlDsa65PublicKey::de_seed(s.0)))?
      .ok_or_else(|| de::Error::invalid_length(0, &s))?;
    let revoked = seq
      .next_element_seed(bounded_seq_seed(TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED, "trust store revocations", s.0, core::marker::PhantomData::<Blake3Hash>))?
      .ok_or_else(|| de::Error::invalid_length(1, &s))?;
    let windows = seq
      .next_element_seed(bounded_seq_seed(TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store keys", s.0, core::marker::PhantomData::<ValidityWindow>))?
      .ok_or_else(|| de::Error::invalid_length(2, &s))?;
    let version: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(3, &s))?;
    let roles = seq
      .next_element_seed(bounded_seq_seed(TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store key roles", s.0, core::marker::PhantomData::<u8>))?
      .ok_or_else(|| de::Error::invalid_length(4, &s))?;
    let signer_names = seq
      .next_element_seed(bounded_seq_seed(TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store signer names", s.0, SignerNameEntrySeed(s.0)))?
      .ok_or_else(|| de::Error::invalid_length(5, &s))?;
    let delegations = seq
      .next_element_seed(bounded_seq_seed(TrustStore::DEFAULT_MAX_TRUST_STORE_DELEGATIONS, "trust store delegations", s.0, PathDelegationSeed(s.0)))?
      .ok_or_else(|| de::Error::invalid_length(6, &s))?;
    let root_threshold = seq.next_element::<u32>()?.ok_or_else(|| de::Error::invalid_length(7, &s))? as usize;
    slot_check(s.0, TrustStore::from_wire(keys, revoked, windows, (version, root_threshold), roles, signer_names, delegations))
  }
);
#[derive(Clone, Copy)]
struct RootCounterSignatureSeed<'a>(&'a ErrorSlot);
impl_seq_seed!(
  RootCounterSignatureSeed<'_> => RootCounterSignature,
  expecting: "root counter-signature",
  de: |s, d| d.deserialize_struct("RootCounterSignature", &["key_id", "signature"], s),
  visit_seq: |s, seq| {
    let key_id: Blake3Hash = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &s))?;
    let signature = seq.next_element_seed(MlDsa65Signature::de_seed(Some(s.0)))?.ok_or_else(|| de::Error::invalid_length(1, &s))?;
    Ok(RootCounterSignature { key_id, signature })
  }
);
#[derive(Clone, Copy)]
pub(super) struct TrustStoreUpdateSeed<'a>(pub(super) &'a ErrorSlot);
impl_seq_seed!(
  TrustStoreUpdateSeed<'_> => TrustStoreUpdate,
  expecting: "trust store update",
  de: |s, d| d.deserialize_struct("TrustStoreUpdate", &["version", "expires_at", "store", "counter_signature", "additional_signatures"], s),
  visit_seq: |s, seq| {
    let version: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &s))?;
    let expires_at: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &s))?;
    let store = seq.next_element_seed(TrustStoreSeed(Some(s.0)))?.ok_or_else(|| de::Error::invalid_length(2, &s))?;
    let counter_signature = seq.next_element_seed(crate::error::OptionSeed(RootCounterSignatureSeed(s.0)))?.ok_or_else(|| de::Error::invalid_length(3, &s))?;
    let additional_signatures = seq
      .next_element_seed(sorted_seq_seed(
        TrustStore::DEFAULT_MAX_ROOT_SIGNATURES - 1,
        "trust store additional root signatures",
        None,
        s.0,
        RootCounterSignatureSeed(s.0),
        |a, b| a.key_id.cmp(&b.key_id),
        |kind, sig| format!("{kind} trust store root signature for ML-DSA-65 key {}", sig.key_id),
      ))?
      .ok_or_else(|| de::Error::invalid_length(4, &s))?;
    Ok(TrustStoreUpdate { version, expires_at, store, counter_signature, additional_signatures })
  }
);
struct IterSeq<F>(usize, F);
impl<F, I> Serialize for IterSeq<F>
where
  F: Fn() -> I,
  I: Iterator,
  I::Item: Serialize,
{
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    let mut seq = s.serialize_seq(Some(self.0))?;
    for item in (self.1)() {
      seq.serialize_element(&item)?;
    }
    seq.end()
  }
}
impl Serialize for TrustStore {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    self.check_limits().map_err(serde::ser::Error::custom)?;
    let windows = IterSeq(self.metas.len(), || self.metas.iter().map(KeyMeta::window));
    let roles = IterSeq(self.metas.len(), || self.metas.iter().map(|m| m.roles().bits()));
    let signer_names = IterSeq(self.signer_names.len(), || self.signer_names.iter().map(|(id, name)| (id, name.as_str())));
    let delegations = IterSeq(self.delegations.len(), || {
      self.delegations.iter().map(|d| (d.name.as_str(), d.roles.bits(), d.key_ids.as_slice(), d.path_patterns.as_slice(), d.path_hash_prefixes.as_slice(), d.terminating))
    });
    (self.keys.as_slice(), self.revoked.as_slice(), windows, self.version, roles, signer_names, delegations, self.root_threshold as u32).serialize(s)
  }
}
impl<'de> Deserialize<'de> for TrustStore {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    de::DeserializeSeed::deserialize(TrustStoreSeed(None), d)
  }
}
impl<'de> Deserialize<'de> for TrustStoreUpdate {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    const FIELDS: &[&str] = &["version", "expires_at", "store", "counter_signature", "additional_signatures"];
    struct TrustStoreUpdateVisitor;
    impl<'de> de::Visitor<'de> for TrustStoreUpdateVisitor {
      type Value = TrustStoreUpdate;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("trust store update")
      }
      fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let version: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &self))?;
        let expires_at: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &self))?;
        let store = seq.next_element_seed(TrustStoreSeed(None))?.ok_or_else(|| de::Error::invalid_length(2, &self))?;
        let counter_signature: Option<RootCounterSignature> = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(3, &self))?;
        let additional_signatures = seq
          .next_element_seed(bounded_seq_seed(TrustStore::DEFAULT_MAX_ROOT_SIGNATURES - 1, "trust store additional root signatures", None, core::marker::PhantomData::<RootCounterSignature>))?
          .ok_or_else(|| de::Error::invalid_length(4, &self))?;
        Ok(TrustStoreUpdate { version, expires_at, store, counter_signature, additional_signatures })
      }
      fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let (mut version, mut expires_at, mut store, mut counter_signature, mut additional_signatures) = (None, None, None, None, None);
        while let Some(key) = map.next_key::<String>()? {
          match key.as_str() {
            "version" => {
              if version.is_some() {
                return Err(de::Error::duplicate_field("version"));
              }
              version = Some(map.next_value()?);
            }
            "expires_at" => {
              if expires_at.is_some() {
                return Err(de::Error::duplicate_field("expires_at"));
              }
              expires_at = Some(map.next_value()?);
            }
            "store" => {
              if store.is_some() {
                return Err(de::Error::duplicate_field("store"));
              }
              store = Some(map.next_value_seed(TrustStoreSeed(None))?);
            }
            "counter_signature" => {
              if counter_signature.is_some() {
                return Err(de::Error::duplicate_field("counter_signature"));
              }
              counter_signature = Some(map.next_value()?);
            }
            "additional_signatures" => {
              if additional_signatures.is_some() {
                return Err(de::Error::duplicate_field("additional_signatures"));
              }
              additional_signatures = Some(map.next_value_seed(bounded_seq_seed(
                TrustStore::DEFAULT_MAX_ROOT_SIGNATURES - 1,
                "trust store additional root signatures",
                None,
                core::marker::PhantomData::<RootCounterSignature>,
              ))?);
            }
            other => return Err(de::Error::unknown_field(other, FIELDS)),
          }
        }
        Ok(TrustStoreUpdate {
          version: version.ok_or_else(|| de::Error::missing_field("version"))?,
          expires_at: expires_at.ok_or_else(|| de::Error::missing_field("expires_at"))?,
          store: store.ok_or_else(|| de::Error::missing_field("store"))?,
          counter_signature: counter_signature.unwrap_or(None),
          additional_signatures: additional_signatures.unwrap_or_default(),
        })
      }
    }
    d.deserialize_struct("TrustStoreUpdate", FIELDS, TrustStoreUpdateVisitor)
  }
}
