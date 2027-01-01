use super::super::{SuspFut, codec_ensure};
#[cfg(feature = "json")]
use crate::scan::find_import_map_insert_pos;
use crate::{
  error::SsrError,
  fragment::decode_postcard,
  head::{HeadKey, HeadKeySet},
  html::Html,
  http::{is_valid_http_field_value, is_valid_same_origin_link_header},
  response::{DEFAULT_MAX_HEADER_VALUE_BYTES, DEFAULT_MAX_OUTPUT_BYTES, validate_identifier_prefix},
  scan::validate_script_style_nonce_offsets,
};
use cordis_integrity::{
  InlineMap, constant_time_eq_32,
  symmetric_key::{SYMMETRIC_KEY_LEN, SymmetricKey, SymmetricKeyRing},
};
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, collections::HashSet, future::Future, prelude::v1::*};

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
  #[serde(skip)]
  pub(super) ordered_spans: Vec<(usize, usize, u64)>,
  #[serde(skip)]
  pub(super) static_bytes: usize,
  #[serde(skip)]
  pub(super) static_nonce_count: usize,
  #[serde(skip)]
  pub(super) has_error_fallback_script: bool,
  #[cfg(feature = "json")]
  #[serde(skip)]
  pub(super) import_map_pos: usize,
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
    let mut state = Self::deserialize(deserializer)?;
    state.validate_and_index::<true>().map_err(serde::de::Error::custom)?;
    Ok(state)
  }
}

/// 32-byte symmetric authentication key for signing and verifying [`PostponedState`] envelopes.
pub type PprKey = SymmetricKey;

/// Primary signing key plus fallback verification keys for zero-downtime PPR key rotation.
pub type PprKeyRing = SymmetricKeyRing;

const PPR_ENVELOPE_VERSION: u8 = 1;
const PPR_ENVELOPE_HEADER_LEN: usize = 1 + SYMMETRIC_KEY_LEN;
const PPR_MAC_DOMAIN: &[u8] = b"cordis-ssr:ppr-state:v1";

#[inline]
fn compute_ppr_mac(key: &PprKey, payload: &[u8]) -> [u8; SYMMETRIC_KEY_LEN] {
  let mut hasher = key.keyed_hasher();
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

#[inline]
fn count_static_nonce_offsets<const CHECK_BOUNDARY: bool>(offsets: &[usize], ordered: &[(usize, usize, u64)]) -> Result<usize, SsrError> {
  if ordered.is_empty() {
    return Ok(offsets.len());
  }
  let (mut si, mut count) = (0usize, 0usize);
  for &off in offsets {
    if CHECK_BOUNDARY {
      while si < ordered.len() && ordered[si].1 < off {
        si += 1;
      }
      codec_ensure(!(si < ordered.len() && (off == ordered[si].0 || off == ordered[si].1)), "nonce offset falls on prelude_span boundary in postponed state")?;
    }
    while si < ordered.len() && ordered[si].1 <= off {
      si += 1;
    }
    if si >= ordered.len() || off < ordered[si].0 {
      count += 1;
    }
  }
  Ok(count)
}

struct InOrderIndex {
  ordered_spans: Vec<(usize, usize, u64)>,
  static_bytes: usize,
  static_nonce_count: usize,
  has_error_fallback_script: bool,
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
    self.validate_inner::<true>().map(|_| ())
  }
  fn validate_and_index<const FULL: bool>(&mut self) -> Result<(), SsrError> {
    let index = self.validate_inner::<FULL>()?;
    self.ordered_spans = index.ordered_spans;
    self.static_bytes = index.static_bytes;
    self.static_nonce_count = index.static_nonce_count;
    self.has_error_fallback_script = index.has_error_fallback_script;
    #[cfg(feature = "json")]
    {
      self.import_map_pos = find_import_map_insert_pos(&self.prelude);
    }
    Ok(())
  }
  pub(super) fn init_in_order_index(&mut self) {
    let mut ordered: Vec<(usize, usize, u64)> = self.slots.iter().map(|s| (s.prelude_span.0, s.prelude_span.1, s.id)).collect();
    if !ordered.is_sorted_by_key(|&(s, _, _)| s) {
      ordered.sort_unstable_by_key(|&(s, _, _)| s);
    }
    let span_bytes: usize = ordered.iter().map(|&(s, e, _)| e - s).sum();
    self.static_bytes = self.prelude.len() - span_bytes;
    self.static_nonce_count = count_static_nonce_offsets::<false>(&self.nonce_offsets, &ordered).unwrap_or(0);
    self.has_error_fallback_script = self.slots.iter().any(|s| s.error_fallback_has_island || !s.error_fallback_nonce_offsets.is_empty());
    self.ordered_spans = ordered;
    #[cfg(feature = "json")]
    {
      self.import_map_pos = find_import_map_insert_pos(&self.prelude);
    }
  }
  fn validate_inner<const FULL: bool>(&self) -> Result<InOrderIndex, SsrError> {
    codec_ensure(self.emitted_bytes == self.prelude.len(), "invalid emitted_bytes in postponed state")?;
    codec_ensure(self.next_id == self.slots.len() as u64, "invalid next_id in postponed state")?;
    if FULL {
      codec_ensure(self.identifier_prefix.is_empty() || validate_identifier_prefix(Some(&self.identifier_prefix)).is_ok(), "invalid identifier_prefix in postponed state")?;
      codec_ensure(HeadKeySet::try_from(self.head_keys.as_slice()).is_ok(), "invalid or duplicate head_key in postponed state")?;
      codec_ensure(validate_script_style_nonce_offsets(&self.prelude, &self.nonce_offsets), "invalid nonce offset in postponed state")?;
    } else {
      validate_nonce_offset_bounds(&self.prelude, &self.nonce_offsets, "invalid nonce offset in postponed state")?;
    }
    let mut seen_keys: HashSet<&str> = if FULL { HashSet::with_capacity(self.slots.len()) } else { HashSet::new() };
    let mut ordered: Vec<(usize, usize, u64)> = Vec::with_capacity(self.slots.len());
    let mut has_error_fallback_script = false;
    for (idx, slot) in self.slots.iter().enumerate() {
      codec_ensure(slot.id == idx as u64 && usize::try_from(slot.id).is_ok(), "invalid slot index in postponed state")?;
      if FULL && !seen_keys.insert(slot.key.as_str()) {
        return Err(SsrError::Codec(format!("duplicate postponed slot key in postponed state: {}", slot.key)));
      }
      let (s, e) = slot.prelude_span;
      codec_ensure(s < e && e <= self.prelude.len() && self.prelude.is_char_boundary(s) && self.prelude.is_char_boundary(e), "invalid prelude_span in postponed state")?;
      ordered.push((s, e, slot.id));
      has_error_fallback_script |= slot.error_fallback_has_island || !slot.error_fallback_nonce_offsets.is_empty();
      if let Some(ref fb) = slot.error_fallback_html {
        if FULL {
          codec_ensure(validate_script_style_nonce_offsets(fb, &slot.error_fallback_nonce_offsets), "invalid error fallback nonce offset in postponed state")?;
        } else {
          validate_nonce_offset_bounds(fb, &slot.error_fallback_nonce_offsets, "invalid error fallback nonce offset in postponed state")?;
        }
      } else {
        codec_ensure(slot.error_fallback_nonce_offsets.is_empty() && !slot.error_fallback_has_island, "invalid error fallback metadata in postponed state")?;
      }
    }
    if ordered.len() > 1 {
      if !ordered.is_sorted_by_key(|&(s, _, _)| s) {
        ordered.sort_unstable_by_key(|&(s, _, _)| s);
      }
      for w in ordered.windows(2) {
        codec_ensure(w[0].1 <= w[1].0, "overlapping prelude_span in postponed state")?;
      }
    }
    let static_nonce_count = if FULL { count_static_nonce_offsets::<true>(&self.nonce_offsets, &ordered)? } else { count_static_nonce_offsets::<false>(&self.nonce_offsets, &ordered)? };
    if FULL {
      for hdr in &self.link_headers {
        codec_ensure(hdr.len() <= DEFAULT_MAX_HEADER_VALUE_BYTES && is_valid_http_field_value(hdr) && is_valid_same_origin_link_header(hdr), "invalid link header in postponed state")?;
      }
    }
    let span_bytes: usize = ordered.iter().map(|&(s, e, _)| e - s).sum();
    Ok(InOrderIndex { ordered_spans: ordered, static_bytes: self.prelude.len() - span_bytes, static_nonce_count, has_error_fallback_script })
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
    let mut state = decode_postcard::<PostponedStateRaw>(bytes, max_bytes)?.0;
    state.validate_and_index::<true>()?;
    Ok(state)
  }
  /// Encodes this state in a versioned binary envelope authenticated with a keyed BLAKE3 MAC.
  ///
  /// Required when persisting or caching `PostponedState` across untrusted storage boundaries.
  pub fn to_signed_bytes(&self, key: impl AsRef<PprKey>) -> Result<Vec<u8>, SsrError> {
    let mut out = Vec::with_capacity(PPR_ENVELOPE_HEADER_LEN.saturating_add(self.prelude.len()).saturating_add(64));
    out.push(PPR_ENVELOPE_VERSION);
    out.extend_from_slice(&[0u8; SYMMETRIC_KEY_LEN]);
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
    let tag: [u8; SYMMETRIC_KEY_LEN] = bytes[1..PPR_ENVELOPE_HEADER_LEN].try_into().map_err(|_| SsrError::Codec("invalid signed postponed state header".into()))?;
    let mac_ok = ring.iter().fold(false, |acc, k| acc | constant_time_eq_32(&compute_ppr_mac(k, payload), &tag));
    codec_ensure(mac_ok, "invalid postponed state signature")?;
    let mut state = decode_postcard::<PostponedStateRaw>(payload, max_bytes)?.0;
    state.validate_and_index::<false>()?;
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
