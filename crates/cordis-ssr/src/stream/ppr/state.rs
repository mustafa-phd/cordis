use super::super::{SuspFut, codec_ensure};
use crate::{
  error::SsrError,
  fragment::decode_postcard,
  head::{DEFAULT_MAX_HEAD_ELEMENTS, HeadKey},
  html::Html,
  http::{is_valid_http_field_value, is_valid_same_origin_link_header},
  response::{DEFAULT_MAX_HEADER_VALUE_BYTES, DEFAULT_MAX_OUTPUT_BYTES, is_valid_identifier_prefix},
  scan::validate_script_style_nonce_offsets,
};
use cordis_integrity::{Blake3Hasher, InlineMap, blake3_hash, constant_time_eq_32};
use serde::{Deserialize, Serialize};
use std::{
  borrow::Cow,
  collections::HashSet,
  fmt,
  future::Future,
  prelude::v1::*,
  sync::atomic::{Ordering, compiler_fence},
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostponedSlot {
  pub(super) id: u64,
  pub(super) key: String,
  pub(super) is_head: bool,
  pub(super) prelude_span: (usize, usize),
  pub(super) error_fallback_html: Option<String>,
  pub(super) error_fallback_nonce_offsets: Vec<usize>,
  pub(super) error_fallback_has_island: bool,
}
macro_rules! impl_getters {
  ($ty:ty { $( $field:ident : $kind:ident -> $ret:ty ),* $(,)? }) => {
    impl $ty { $( impl_getters!(@one $field, $kind, $ret); )* }
  };
  (@one $f:ident, copy, $ret:ty) => { #[inline] pub fn $f(&self) -> $ret { self.$f } };
  (@one $f:ident, ref, $ret:ty) => { #[inline] pub fn $f(&self) -> $ret { &self.$f } };
  (@one $f:ident, opt, $ret:ty) => { #[inline] pub fn $f(&self) -> $ret { self.$f.as_deref() } };
}
impl_getters!(PostponedSlot {
  id: copy -> u64,
  key: ref -> &str,
  is_head: copy -> bool,
  prelude_span: copy -> (usize, usize),
  error_fallback_html: opt -> Option<&str>,
  error_fallback_nonce_offsets: ref -> &[usize],
  error_fallback_has_island: copy -> bool,
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct PostponedState {
  pub(super) prelude: String,
  pub(super) tail: Option<String>,
  pub(super) slots: Vec<PostponedSlot>,
  pub(super) nonce_offsets: Vec<usize>,
  pub(super) head_keys: Vec<HeadKey>,
  pub(super) has_island: bool,
  pub(super) link_headers: Vec<String>,
  pub(super) emitted_bytes: usize,
  pub(super) next_id: u64,
  #[serde(default)]
  pub(super) identifier_prefix: String,
}
#[derive(Deserialize)]
struct PostponedStateRaw(#[serde(with = "PostponedState")] PostponedState);
impl Serialize for PostponedState {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    Self::serialize(self, serializer)
  }
}
impl<'de> Deserialize<'de> for PostponedState {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    let state = Self::deserialize(deserializer)?;
    state.validate().map_err(serde::de::Error::custom)?;
    Ok(state)
  }
}

/// 32-byte symmetric authentication key for signing and verifying [`PostponedState`] envelopes.
#[derive(Clone, Eq)]
pub struct PprKey([u8; 32]);
impl PartialEq for PprKey {
  #[inline]
  fn eq(&self, other: &Self) -> bool {
    constant_time_eq_32(&self.0, &other.0)
  }
}
impl fmt::Debug for PprKey {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_tuple("PprKey").field(&"[REDACTED]").finish()
  }
}
impl PprKey {
  pub const fn from_bytes(bytes: [u8; 32]) -> Self {
    Self(bytes)
  }
  pub fn from_secret(secret: &[u8]) -> Self {
    Self(*blake3_hash(secret).as_bytes())
  }
}
impl AsRef<Self> for PprKey {
  #[inline]
  fn as_ref(&self) -> &Self {
    self
  }
}
impl Drop for PprKey {
  fn drop(&mut self) {
    self.0.fill(0);
    std::hint::black_box(&self.0);
    compiler_fence(Ordering::SeqCst);
  }
}

/// Primary signing key plus fallback verification keys for zero-downtime PPR key rotation.
#[derive(Clone, PartialEq, Eq)]
pub struct PprKeyRing {
  primary: PprKey,
  fallbacks: Vec<PprKey>,
}
impl fmt::Debug for PprKeyRing {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("PprKeyRing").field("primary", &self.primary).field("fallbacks", &self.fallbacks.len()).finish()
  }
}
impl PprKeyRing {
  pub fn new(primary: PprKey) -> Self {
    Self { primary, fallbacks: Vec::new() }
  }
  pub fn with_fallback(mut self, key: PprKey) -> Self {
    self.fallbacks.push(key);
    self
  }
  pub fn with_fallbacks(mut self, keys: impl IntoIterator<Item = PprKey>) -> Self {
    self.fallbacks.extend(keys);
    self
  }
  #[inline]
  pub fn primary(&self) -> &PprKey {
    &self.primary
  }
  #[inline]
  pub fn fallbacks(&self) -> &[PprKey] {
    &self.fallbacks
  }
}
impl AsRef<PprKey> for PprKeyRing {
  #[inline]
  fn as_ref(&self) -> &PprKey {
    &self.primary
  }
}
impl From<PprKey> for PprKeyRing {
  fn from(primary: PprKey) -> Self {
    Self::new(primary)
  }
}

const PPR_ENVELOPE_VERSION: u8 = 1;
const PPR_ENVELOPE_HEADER_LEN: usize = 1 + 32;
const PPR_MAC_DOMAIN: &[u8] = b"cordis-ssr:ppr-state:v1";

#[inline]
fn compute_ppr_mac(key: &PprKey, payload: &[u8]) -> [u8; 32] {
  let mut hasher = Blake3Hasher::new_keyed(&key.0);
  hasher.update(PPR_MAC_DOMAIN).update_len_prefixed(payload);
  *hasher.finalize().as_bytes()
}

#[inline]
fn validate_nonce_offset_bounds(src: &str, offsets: &[usize], msg: &str) -> Result<(), SsrError> {
  let mut prev = 0usize;
  for (i, &off) in offsets.iter().enumerate() {
    codec_ensure((i == 0 || off > prev) && off <= src.len() && src.is_char_boundary(off), msg)?;
    prev = off;
  }
  Ok(())
}

impl_getters!(PostponedState {
  prelude: ref -> &str,
  tail: opt -> Option<&str>,
  slots: ref -> &[PostponedSlot],
  nonce_offsets: ref -> &[usize],
  has_island: copy -> bool,
  link_headers: ref -> &[String],
  emitted_bytes: copy -> usize,
  next_id: copy -> u64,
  identifier_prefix: ref -> &str,
});
impl PostponedState {
  pub fn validate(&self) -> Result<(), SsrError> {
    codec_ensure(self.emitted_bytes == self.prelude.len(), "invalid emitted_bytes in postponed state")?;
    codec_ensure(self.next_id == self.slots.len() as u64, "invalid next_id in postponed state")?;
    codec_ensure(self.identifier_prefix.is_empty() || is_valid_identifier_prefix(&self.identifier_prefix), "invalid identifier_prefix in postponed state")?;
    codec_ensure(self.head_keys.len() <= DEFAULT_MAX_HEAD_ELEMENTS, "head_keys limit exceeded in postponed state")?;
    let mut seen_head_keys: HashSet<&HeadKey> = HashSet::with_capacity(self.head_keys.len());
    for key in &self.head_keys {
      codec_ensure(key.is_normalized() && seen_head_keys.insert(key), "invalid or duplicate head_key in postponed state")?;
    }
    codec_ensure(validate_script_style_nonce_offsets(&self.prelude, &self.nonce_offsets), "invalid nonce offset in postponed state")?;
    let mut seen_keys: HashSet<&str> = HashSet::with_capacity(self.slots.len());
    let mut spans: Vec<(usize, usize)> = Vec::with_capacity(self.slots.len());
    for (idx, slot) in self.slots.iter().enumerate() {
      codec_ensure(slot.id == idx as u64 && usize::try_from(slot.id).is_ok(), "invalid slot index in postponed state")?;
      if !seen_keys.insert(slot.key.as_str()) {
        return Err(SsrError::Codec(format!("duplicate postponed slot key in postponed state: {}", slot.key)));
      }
      let (s, e) = slot.prelude_span;
      codec_ensure(s < e && e <= self.prelude.len() && self.prelude.is_char_boundary(s) && self.prelude.is_char_boundary(e), "invalid prelude_span in postponed state")?;
      spans.push((s, e));
      if let Some(ref fb) = slot.error_fallback_html {
        codec_ensure(validate_script_style_nonce_offsets(fb, &slot.error_fallback_nonce_offsets), "invalid error fallback nonce offset in postponed state")?;
      } else {
        codec_ensure(slot.error_fallback_nonce_offsets.is_empty() && !slot.error_fallback_has_island, "invalid error fallback metadata in postponed state")?;
      }
    }
    if spans.len() > 1 {
      spans.sort_unstable_by_key(|&(s, _)| s);
      for w in spans.windows(2) {
        codec_ensure(w[0].1 <= w[1].0, "overlapping prelude_span in postponed state")?;
      }
    }
    if !spans.is_empty() && !self.nonce_offsets.is_empty() {
      let mut si = 0usize;
      for &off in &self.nonce_offsets {
        while si < spans.len() && spans[si].1 < off {
          si += 1;
        }
        codec_ensure(!(si < spans.len() && (off == spans[si].0 || off == spans[si].1)), "nonce offset falls on prelude_span boundary in postponed state")?;
      }
    }
    for hdr in &self.link_headers {
      codec_ensure(hdr.len() <= DEFAULT_MAX_HEADER_VALUE_BYTES && is_valid_http_field_value(hdr) && is_valid_same_origin_link_header(hdr), "invalid link header in postponed state")?;
    }
    Ok(())
  }
  fn validate_structural_bounds(&self) -> Result<(), SsrError> {
    codec_ensure(self.emitted_bytes == self.prelude.len(), "invalid emitted_bytes in postponed state")?;
    codec_ensure(self.next_id == self.slots.len() as u64, "invalid next_id in postponed state")?;
    validate_nonce_offset_bounds(&self.prelude, &self.nonce_offsets, "invalid nonce offset in postponed state")?;
    for (idx, slot) in self.slots.iter().enumerate() {
      codec_ensure(slot.id == idx as u64 && usize::try_from(slot.id).is_ok(), "invalid slot index in postponed state")?;
      let (s, e) = slot.prelude_span;
      codec_ensure(s < e && e <= self.prelude.len() && self.prelude.is_char_boundary(s) && self.prelude.is_char_boundary(e), "invalid prelude_span in postponed state")?;
      if let Some(ref fb) = slot.error_fallback_html {
        validate_nonce_offset_bounds(fb, &slot.error_fallback_nonce_offsets, "invalid error fallback nonce offset in postponed state")?;
      } else {
        codec_ensure(slot.error_fallback_nonce_offsets.is_empty() && !slot.error_fallback_has_island, "invalid error fallback metadata in postponed state")?;
      }
    }
    Ok(())
  }
  /// Encodes this state as raw unsigned `postcard` bytes.
  ///
  /// For untrusted caches or external storage, prefer [`Self::to_signed_bytes`] and [`Self::from_signed_bytes`].
  pub fn to_bytes(&self) -> Result<Vec<u8>, SsrError> {
    postcard::to_allocvec(self).map_err(|e| SsrError::Codec(e.to_string()))
  }
  /// Decodes and validates raw unsigned `postcard` bytes using [`DEFAULT_MAX_OUTPUT_BYTES`].
  ///
  /// For untrusted caches or external storage, use [`Self::from_signed_bytes`] instead.
  pub fn from_bytes(bytes: &[u8]) -> Result<Self, SsrError> {
    Self::from_bytes_with_limit(bytes, DEFAULT_MAX_OUTPUT_BYTES)
  }
  /// Decodes and validates raw unsigned `postcard` bytes with an explicit payload size limit.
  ///
  /// For untrusted caches or external storage, use [`Self::from_signed_bytes_with_limit`] instead.
  pub fn from_bytes_with_limit(bytes: &[u8], max_bytes: usize) -> Result<Self, SsrError> {
    let state = decode_postcard::<PostponedStateRaw>(bytes, max_bytes)?.0;
    state.validate()?;
    Ok(state)
  }
  /// Encodes this state in a versioned binary envelope authenticated with a keyed BLAKE3 MAC.
  ///
  /// Required when persisting or caching `PostponedState` across untrusted storage boundaries.
  pub fn to_signed_bytes(&self, key: impl AsRef<PprKey>) -> Result<Vec<u8>, SsrError> {
    let mut out = Vec::with_capacity(PPR_ENVELOPE_HEADER_LEN.saturating_add(self.prelude.len()).saturating_add(64));
    out.push(PPR_ENVELOPE_VERSION);
    out.extend_from_slice(&[0u8; 32]);
    let mut out = postcard::to_extend(self, out).map_err(|e| SsrError::Codec(e.to_string()))?;
    let mac = compute_ppr_mac(key.as_ref(), &out[PPR_ENVELOPE_HEADER_LEN..]);
    out[1..PPR_ENVELOPE_HEADER_LEN].copy_from_slice(&mac);
    Ok(out)
  }
  /// Verifies the keyed BLAKE3 MAC envelope in constant time before decoding and validating the state.
  ///
  /// Required when loading `PostponedState` from untrusted caches or external storage.
  pub fn from_signed_bytes(bytes: &[u8], ring: &PprKeyRing) -> Result<Self, SsrError> {
    Self::from_signed_bytes_with_limit(bytes, ring, DEFAULT_MAX_OUTPUT_BYTES)
  }
  /// Verifies the keyed BLAKE3 MAC envelope in constant time before decoding and validating the state
  /// with an explicit `postcard` payload byte limit.
  pub fn from_signed_bytes_with_limit(bytes: &[u8], ring: &PprKeyRing, max_bytes: usize) -> Result<Self, SsrError> {
    codec_ensure(bytes.len() >= PPR_ENVELOPE_HEADER_LEN, "truncated signed postponed state envelope")?;
    codec_ensure(bytes[0] == PPR_ENVELOPE_VERSION, "unsupported signed postponed state version")?;
    let payload = &bytes[PPR_ENVELOPE_HEADER_LEN..];
    codec_ensure(payload.len() <= max_bytes, "signed postponed state exceeds size limit")?;
    let tag: [u8; 32] = bytes[1..PPR_ENVELOPE_HEADER_LEN].try_into().map_err(|_| SsrError::Codec("invalid signed postponed state header".into()))?;
    let mac_ok = std::iter::once(&ring.primary).chain(ring.fallbacks.iter()).fold(false, |acc, k| acc | constant_time_eq_32(&compute_ppr_mac(k, payload), &tag));
    codec_ensure(mac_ok, "invalid postponed state signature")?;
    let state = decode_postcard::<PostponedStateRaw>(payload, max_bytes)?.0;
    state.validate_structural_bounds()?;
    Ok(state)
  }
  #[inline]
  pub fn slot(&self, id: u64) -> Option<&PostponedSlot> {
    usize::try_from(id).ok().and_then(|i| self.slots.get(i))
  }
  pub fn build_slot_index(&self) -> InlineMap<&str, usize> {
    let mut map = InlineMap::new();
    for (idx, slot) in self.slots.iter().enumerate() {
      map.insert_if_absent(slot.key.as_str(), idx);
    }
    map
  }
}

#[derive(Default)]
pub struct PostponedSlots {
  slots: InlineMap<Cow<'static, str>, SuspFut>,
}
impl PostponedSlots {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn insert(mut self, key: impl Into<Cow<'static, str>>, content: impl Future<Output = Html> + Send + 'static) -> Self {
    self.slots.insert(key.into(), Box::pin(async move { Ok(content.await) }));
    self
  }
  pub fn try_insert<E: Into<SsrError>>(mut self, key: impl Into<Cow<'static, str>>, content: impl Future<Output = Result<Html, E>> + Send + 'static) -> Self {
    self.slots.insert(key.into(), Box::pin(async move { content.await.map_err(Into::into) }));
    self
  }
  pub fn len(&self) -> usize {
    self.slots.len()
  }
  pub fn is_empty(&self) -> bool {
    self.slots.is_empty()
  }
  pub(super) fn take(&mut self, key: &str) -> Option<SuspFut> {
    self.slots.remove(key)
  }
}
