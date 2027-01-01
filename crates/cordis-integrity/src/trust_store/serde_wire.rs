use super::*;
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
struct PathPatternSeed<'a>(Option<&'a ErrorSlot>);
impl<'de> serde::de::DeserializeSeed<'de> for PathPatternSeed<'_> {
  type Value = String;
  fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<String, D::Error> {
    let pattern = bounded_str_seed(PathDelegation::MAX_PATH_BYTES, "path delegation pattern bytes", Some("path delegation pattern cannot be empty"), self.0).deserialize(d)?;
    let normalized = slot_check(self.0, normalize_path_pattern(&pattern))?;
    if normalized.as_ref() != pattern.as_str() {
      return slot_check(self.0, Err(ser_err(format!("non-canonical path delegation pattern {pattern:?}"))));
    }
    Ok(pattern)
  }
}
#[derive(Clone, Copy)]
struct PathHashPrefixSeed<'a>(Option<&'a ErrorSlot>);
impl<'de> serde::de::DeserializeSeed<'de> for PathHashPrefixSeed<'_> {
  type Value = String;
  fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<String, D::Error> {
    let prefix = bounded_str_seed(PathDelegation::MAX_HASH_PREFIX_BYTES, "path delegation hash prefix bytes", Some("path delegation hash prefix cannot be empty"), self.0).deserialize(d)?;
    let normalized = slot_check(self.0, normalize_hash_prefix(&prefix))?;
    if normalized.as_ref() != prefix.as_str() {
      return slot_check(self.0, Err(ser_err(format!("non-canonical path delegation hash prefix {prefix:?}"))));
    }
    Ok(prefix)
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
    let roles = slot_check(
      s.0,
      KeyRoles::from_bits(role_bits)
        .filter(|r| !r.is_empty())
        .ok_or_else(|| ser_err(format!("{} path delegation roles bitmask 0x{role_bits:02x}", if role_bits == 0 { "empty" } else { "invalid" }))),
    )?;
    let key_ids = seq
      .next_element_seed(bounded_seq_seed(PathDelegation::MAX_KEYS, "path delegation keys", s.0, core::marker::PhantomData::<Blake3Hash>))?
      .ok_or_else(|| de::Error::invalid_length(2, &s))?;
    let path_patterns = seq
      .next_element_seed(bounded_seq_seed(PathDelegation::MAX_PATTERNS, "path delegation patterns", s.0, PathPatternSeed(s.0)))?
      .ok_or_else(|| de::Error::invalid_length(3, &s))?;
    let path_hash_prefixes = seq
      .next_element_seed(bounded_seq_seed(PathDelegation::MAX_HASH_PREFIXES, "path delegation hash prefixes", s.0, PathHashPrefixSeed(s.0)))?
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
  de: |s, d| d.deserialize_tuple(7, s),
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
    slot_check(s.0, TrustStore::from_wire(keys, revoked, windows, version, roles, signer_names, delegations))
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
pub(super) struct TrustStoreUpdateSeed<'a>(pub(super) &'a ErrorSlot);
impl_seq_seed!(
  TrustStoreUpdateSeed<'_> => TrustStoreUpdate,
  expecting: "trust store update",
  de: |s, d| d.deserialize_struct("TrustStoreUpdate", &["version", "expires_at", "store", "counter_signature"], s),
  visit_seq: |s, seq| {
    let version: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &s))?;
    let expires_at: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &s))?;
    let store = seq.next_element_seed(TrustStoreSeed(Some(s.0)))?.ok_or_else(|| de::Error::invalid_length(2, &s))?;
    let counter_signature = seq.next_element_seed(crate::error::OptionSeed(RootCounterSignatureSeed(s.0)))?.ok_or_else(|| de::Error::invalid_length(3, &s))?;
    Ok(TrustStoreUpdate { version, expires_at, store, counter_signature })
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
    (
      self.keys.as_slice(),
      self.revoked.as_slice(),
      IterSeq(self.metas.len(), || self.metas.iter().map(KeyMeta::window)),
      self.version,
      IterSeq(self.metas.len(), || self.metas.iter().map(|m| m.roles().bits())),
      IterSeq(self.signer_names.len(), || self.signer_names.iter().map(|(id, name)| (id, name.as_str()))),
      IterSeq(self.delegations.len(), || {
        self.delegations.iter().map(|d| (d.name.as_str(), d.roles.bits(), d.key_ids.as_slice(), d.path_patterns.as_slice(), d.path_hash_prefixes.as_slice(), d.terminating))
      }),
    )
      .serialize(s)
  }
}
impl<'de> Deserialize<'de> for TrustStore {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    de::DeserializeSeed::deserialize(TrustStoreSeed(None), d)
  }
}
