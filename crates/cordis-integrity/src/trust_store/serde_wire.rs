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
pub(super) struct TrustStoreSeed<'a>(pub(super) Option<&'a ErrorSlot>);
impl_seq_seed!(
  TrustStoreSeed<'_> => TrustStore,
  expecting: "trust store",
  de: |s, d| d.deserialize_tuple(6, s),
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
    slot_check(s.0, TrustStore::from_wire(keys, revoked, windows, version, roles, signer_names))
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
struct OptionSeed<S>(S);
impl<'de, S: de::DeserializeSeed<'de>> de::Visitor<'de> for OptionSeed<S> {
  type Value = Option<S::Value>;
  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("optional value")
  }
  fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
    Ok(None)
  }
  fn visit_some<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
    self.0.deserialize(d).map(Some)
  }
}
impl<'de, S: de::DeserializeSeed<'de>> de::DeserializeSeed<'de> for OptionSeed<S> {
  type Value = Option<S::Value>;
  fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
    d.deserialize_option(self)
  }
}
pub(super) struct TrustStoreUpdateSeed<'a>(pub(super) &'a ErrorSlot);
impl_seq_seed!(
  TrustStoreUpdateSeed<'_> => TrustStoreUpdate,
  expecting: "trust store update",
  de: |s, d| d.deserialize_struct("TrustStoreUpdate", &["version", "expires_at", "store", "counter_signature"], s),
  visit_seq: |s, seq| {
    let version: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &s))?;
    let expires_at: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &s))?;
    let store = seq.next_element_seed(TrustStoreSeed(Some(s.0)))?.ok_or_else(|| de::Error::invalid_length(2, &s))?;
    let counter_signature = seq.next_element_seed(OptionSeed(RootCounterSignatureSeed(s.0)))?.ok_or_else(|| de::Error::invalid_length(3, &s))?;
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
    let active = self.sorted_active_indices();
    let revoked = self.sorted_revoked_indices();
    (
      IterSeq(active.len(), || active.iter().map(|&i| &self.keys[i])),
      IterSeq(revoked.len(), || revoked.iter().map(|&i| &self.revoked[i])),
      IterSeq(active.len(), || active.iter().map(|&i| self.metas[i].window())),
      self.version,
      IterSeq(active.len(), || active.iter().map(|&i| self.metas[i].roles().bits())),
      IterSeq(self.signer_names.len(), || self.signer_names.iter().map(|(id, name)| (id, name.as_str()))),
    )
      .serialize(s)
  }
}
impl<'de> Deserialize<'de> for TrustStore {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    de::DeserializeSeed::deserialize(TrustStoreSeed(None), d)
  }
}
