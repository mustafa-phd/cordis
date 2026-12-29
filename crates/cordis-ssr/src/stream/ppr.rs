use super::{
  HtmlStream, PendItem, PendKind, PreparedStream, SWAP_RUNTIME_BODY, SpliceTrack, StreamCore, SuspFut, To, assemble_with_root_attrs_tracked, check_aborted, check_max_bytes,
  engine::{EngineMode, InOrderMode, OooMode, StreamEngine, resolve_blocking_slice_inner},
  find_closing_tail_start, limit_err, make_to, notify_prepare_err, shell_timeout_to, slot_index, slot_set, stream_from_engine, tail_scripts_extra, valid_nonce, validate_bootstrap,
  walk::{HeadShell, HeadState, Seg, TmplSink, WalkBudget, WalkMode, alloc_slot_id, emit_slot_marker, hoist_or_flatten_head, segs_bytes, walk_body_then_head, walk_with_sink},
};
use crate::{
  error::SsrError,
  fragment::decode_postcard,
  head::{AttrCollector, DEFAULT_MAX_HEAD_ELEMENTS, HeadKey, HeadKeySet, LinkHeaderSet},
  html::{Attrs, Html, raw},
  http::{is_valid_http_field_value, is_valid_same_origin_link_header},
  response::{DEFAULT_MAX_HEADER_VALUE_BYTES, DEFAULT_MAX_OUTPUT_BYTES, NoncePolicy, RenderOptions, StreamingMode, is_valid_identifier_prefix, require_script_nonce, validate_identifier_prefix},
  scan::validate_script_style_nonce_offsets,
};
use cordis_integrity::{Blake3Hasher, InlineMap, blake3_hash, constant_time_eq_32};
use serde::{Deserialize, Serialize};
use std::{
  borrow::Cow,
  collections::{HashSet, VecDeque},
  fmt,
  future::Future,
  prelude::v1::*,
  sync::atomic::{Ordering, compiler_fence},
};

#[derive(Default)]
struct FallbackWalk {
  nonce_offsets: Vec<usize>,
}
impl WalkMode for FallbackWalk {
  const TRACK_NONCES: bool = true;
  fn on_head(&mut self, v: Vec<Html>, _out: &mut String, _budget: &mut WalkBudget) -> Option<Vec<Html>> {
    hoist_or_flatten_head(None, v)
  }
  fn on_root_attrs(&mut self, _is_body: bool, _attrs: Attrs, _out: &mut String, _budget: &mut WalkBudget) {}
  fn on_head_tag(&mut self, _tag: &'static str, _ch: Vec<Html>, _out: &mut String, _budget: &mut WalkBudget) -> bool {
    false
  }
  fn on_async<T: TmplSink>(
    &mut self, fb_node: Option<Html>, _err_fb: Option<Box<Html>>, _content: SuspFut, _out: &mut String, _tmpl: &mut T, _budget: &mut WalkBudget,
  ) -> Option<(Option<Html>, Option<u64>)> {
    Some((fb_node, None))
  }
  #[inline(always)]
  fn record_nonce_offset(&mut self, off: usize) {
    self.nonce_offsets.push(off);
  }
}

struct PrerenderWalk<'a> {
  head: Option<&'a mut HeadState>,
  slots: &'a mut Vec<PostponedSlot>,
  seen_keys: &'a mut HashSet<String>,
  nid: &'a mut u64,
  is_head: bool,
  id_prefix: &'a str,
  slot_depth: usize,
  pre_slot_count: usize,
  pre_nonce_offsets: Vec<usize>,
  nonce_offsets: Vec<usize>,
}
impl<'a> PrerenderWalk<'a> {
  fn new(head: Option<&'a mut HeadState>, slots: &'a mut Vec<PostponedSlot>, seen_keys: &'a mut HashSet<String>, nid: &'a mut u64, is_head: bool, id_prefix: &'a str) -> Self {
    Self { head, slots, seen_keys, nid, is_head, id_prefix, slot_depth: 0, pre_slot_count: 0, pre_nonce_offsets: Vec::new(), nonce_offsets: Vec::new() }
  }
}
impl WalkMode for PrerenderWalk<'_> {
  const TRACK_NONCES: bool = true;
  #[inline(always)]
  fn track_rawtext(&self) -> bool {
    true
  }
  fn id_prefix(&self) -> &str {
    self.id_prefix
  }
  fn on_head(&mut self, v: Vec<Html>, _out: &mut String, _budget: &mut WalkBudget) -> Option<Vec<Html>> {
    hoist_or_flatten_head(self.head.as_deref_mut(), v)
  }
  fn on_root_attrs(&mut self, is_body: bool, attrs: Attrs, _out: &mut String, _budget: &mut WalkBudget) {
    if let Some(hs) = self.head.as_deref_mut() {
      hs.hoisted.extend([if is_body { Html::BodyAttrs(attrs) } else { Html::HtmlAttrs(attrs) }]);
    }
  }
  fn on_head_tag(&mut self, tag: &'static str, ch: Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> bool {
    if let Some(hs) = self.head.as_deref_mut() {
      let capture_first = hs.shell.0.is_none();
      hs.capture_head_tag(tag, ch, out, Some(budget), false);
      if capture_first {
        self.pre_nonce_offsets = std::mem::take(&mut self.nonce_offsets);
        self.pre_slot_count = self.slots.len();
      }
      true
    } else {
      false
    }
  }
  fn on_async<T: TmplSink>(
    &mut self, fb_node: Option<Html>, _err_fb: Option<Box<Html>>, _content: SuspFut, _out: &mut String, _tmpl: &mut T, _budget: &mut WalkBudget,
  ) -> Option<(Option<Html>, Option<u64>)> {
    Some((fb_node, None))
  }
  fn on_postponed<T: TmplSink>(&mut self, key: Cow<'static, str>, fb: Html, err_fb: Option<Box<Html>>, out: &mut String, tmpl: &mut T, budget: &mut WalkBudget) -> Option<(Option<Html>, Option<u64>)> {
    if budget.in_rawtext() || self.slot_depth != 0 {
      return Some((Some(fb), None));
    }
    if self.seen_keys.contains(key.as_ref()) {
      budget.err.get_or_insert_with(|| SsrError::Codec(format!("duplicate postponed slot key: {key}")));
      return None;
    }
    let id = alloc_slot_id(self.nid, budget)?;
    let (error_fallback_html, error_fallback_nonce_offsets, error_fallback_has_island) = if let Some(efb) = err_fb {
      let mut fb_html = String::new();
      let mut fb_island = false;
      let mut fb_walk = FallbackWalk::default();
      let mut fb_budget = WalkBudget::new(budget.base_bytes.saturating_add(out.len()), budget.max_bytes, budget.max_suspense);
      walk_with_sink::<_, _, _, false>([*efb], &mut fb_html, &mut fb_island, None, &mut fb_budget, &mut fb_walk, ());
      if let Some(e) = fb_budget.err {
        budget.err = Some(e);
        return None;
      }
      (Some(fb_html), fb_walk.nonce_offsets, fb_island)
    } else {
      (None, Vec::new(), false)
    };
    let start = out.len();
    emit_slot_marker(tmpl, out, self.id_prefix, id);
    let key = key.into_owned();
    self.seen_keys.insert(key.clone());
    self.slots.push(PostponedSlot { id, key, is_head: self.is_head, prelude_span: (start, start), error_fallback_html, error_fallback_nonce_offsets, error_fallback_has_island });
    self.slot_depth += 1;
    Some((Some(fb), Some(id)))
  }
  fn on_end_slot(&mut self, id: u64, end_off: usize) {
    self.slot_depth = self.slot_depth.saturating_sub(1);
    if let Ok(idx) = usize::try_from(id)
      && let Some(slot) = self.slots.get_mut(idx)
    {
      slot.prelude_span.1 = end_off;
    }
  }
  #[inline(always)]
  fn record_nonce_offset(&mut self, off: usize) {
    if self.slot_depth == 0 {
      self.nonce_offsets.push(off);
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostponedSlot {
  id: u64,
  key: String,
  is_head: bool,
  prelude_span: (usize, usize),
  error_fallback_html: Option<String>,
  error_fallback_nonce_offsets: Vec<usize>,
  error_fallback_has_island: bool,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PostponedState {
  prelude: String,
  tail: Option<String>,
  slots: Vec<PostponedSlot>,
  nonce_offsets: Vec<usize>,
  head_keys: Vec<HeadKey>,
  has_island: bool,
  link_headers: Vec<String>,
  emitted_bytes: usize,
  next_id: u64,
  identifier_prefix: String,
}
#[derive(Deserialize)]
struct PostponedStateWire {
  prelude: String,
  tail: Option<String>,
  slots: Vec<PostponedSlot>,
  nonce_offsets: Vec<usize>,
  head_keys: Vec<HeadKey>,
  has_island: bool,
  link_headers: Vec<String>,
  emitted_bytes: usize,
  next_id: u64,
  #[serde(default)]
  identifier_prefix: String,
}
impl From<PostponedStateWire> for PostponedState {
  fn from(wire: PostponedStateWire) -> Self {
    Self {
      prelude: wire.prelude,
      tail: wire.tail,
      slots: wire.slots,
      nonce_offsets: wire.nonce_offsets,
      head_keys: wire.head_keys,
      has_island: wire.has_island,
      link_headers: wire.link_headers,
      emitted_bytes: wire.emitted_bytes,
      next_id: wire.next_id,
      identifier_prefix: wire.identifier_prefix,
    }
  }
}
impl<'de> Deserialize<'de> for PostponedState {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    let state = Self::from(PostponedStateWire::deserialize(deserializer)?);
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

fn validate_nonce_offsets(html: &str, offsets: &[usize], msg: &str) -> Result<(), SsrError> {
  if !validate_script_style_nonce_offsets(html, offsets) {
    return Err(SsrError::Codec(msg.into()));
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
    if self.emitted_bytes != self.prelude.len() {
      return Err(SsrError::Codec("invalid emitted_bytes in postponed state".into()));
    }
    if self.next_id != self.slots.len() as u64 {
      return Err(SsrError::Codec("invalid next_id in postponed state".into()));
    }
    if !self.identifier_prefix.is_empty() && !is_valid_identifier_prefix(&self.identifier_prefix) {
      return Err(SsrError::Codec("invalid identifier_prefix in postponed state".into()));
    }
    if self.head_keys.len() > DEFAULT_MAX_HEAD_ELEMENTS {
      return Err(SsrError::Codec("head_keys limit exceeded in postponed state".into()));
    }
    let mut seen_head_keys: HashSet<&HeadKey> = HashSet::with_capacity(self.head_keys.len());
    for key in &self.head_keys {
      if !key.is_normalized() || !seen_head_keys.insert(key) {
        return Err(SsrError::Codec("invalid or duplicate head_key in postponed state".into()));
      }
    }
    validate_nonce_offsets(&self.prelude, &self.nonce_offsets, "invalid nonce offset in postponed state")?;
    let mut seen_keys: HashSet<&str> = HashSet::with_capacity(self.slots.len());
    let mut spans: Vec<(usize, usize)> = Vec::with_capacity(self.slots.len());
    for (idx, slot) in self.slots.iter().enumerate() {
      if slot.id != idx as u64 || usize::try_from(slot.id).is_err() {
        return Err(SsrError::Codec("invalid slot index in postponed state".into()));
      }
      if !seen_keys.insert(slot.key.as_str()) {
        return Err(SsrError::Codec(format!("duplicate postponed slot key in postponed state: {}", slot.key)));
      }
      let (s, e) = slot.prelude_span;
      if s >= e || e > self.prelude.len() || !self.prelude.is_char_boundary(s) || !self.prelude.is_char_boundary(e) {
        return Err(SsrError::Codec("invalid prelude_span in postponed state".into()));
      }
      spans.push((s, e));
      if let Some(ref fb) = slot.error_fallback_html {
        validate_nonce_offsets(fb, &slot.error_fallback_nonce_offsets, "invalid error fallback nonce offset in postponed state")?;
      } else if !slot.error_fallback_nonce_offsets.is_empty() || slot.error_fallback_has_island {
        return Err(SsrError::Codec("invalid error fallback metadata in postponed state".into()));
      }
    }
    if spans.len() > 1 {
      spans.sort_unstable_by_key(|&(s, _)| s);
      for w in spans.windows(2) {
        if w[0].1 > w[1].0 {
          return Err(SsrError::Codec("overlapping prelude_span in postponed state".into()));
        }
      }
    }
    if !spans.is_empty() && !self.nonce_offsets.is_empty() {
      let mut si = 0usize;
      for &off in &self.nonce_offsets {
        while si < spans.len() && spans[si].1 < off {
          si += 1;
        }
        if si < spans.len() && off >= spans[si].0 && off <= spans[si].1 {
          return Err(SsrError::Codec("nonce offset falls inside prelude_span in postponed state".into()));
        }
      }
    }
    for hdr in &self.link_headers {
      if hdr.len() > DEFAULT_MAX_HEADER_VALUE_BYTES || !is_valid_http_field_value(hdr) || !is_valid_same_origin_link_header(hdr) {
        return Err(SsrError::Codec("invalid link header in postponed state".into()));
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
    let state = Self::from(decode_postcard::<PostponedStateWire>(bytes, max_bytes)?);
    state.validate()?;
    Ok(state)
  }
  /// Encodes this state in a versioned binary envelope authenticated with a keyed BLAKE3 MAC.
  ///
  /// Required when persisting or caching `PostponedState` across untrusted storage boundaries.
  pub fn to_signed_bytes(&self, key: impl AsRef<PprKey>) -> Result<Vec<u8>, SsrError> {
    let payload = self.to_bytes()?;
    let mac = compute_ppr_mac(key.as_ref(), &payload);
    let mut out = Vec::with_capacity(PPR_ENVELOPE_HEADER_LEN.saturating_add(payload.len()));
    out.push(PPR_ENVELOPE_VERSION);
    out.extend_from_slice(&mac);
    out.extend_from_slice(&payload);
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
    if bytes.len() < PPR_ENVELOPE_HEADER_LEN {
      return Err(SsrError::Codec("truncated signed postponed state envelope".into()));
    }
    if bytes[0] != PPR_ENVELOPE_VERSION {
      return Err(SsrError::Codec("unsupported signed postponed state version".into()));
    }
    let payload = &bytes[PPR_ENVELOPE_HEADER_LEN..];
    if payload.len() > max_bytes {
      return Err(SsrError::Codec("signed postponed state exceeds size limit".into()));
    }
    let Ok(tag): Result<[u8; 32], _> = bytes[1..PPR_ENVELOPE_HEADER_LEN].try_into() else {
      return Err(SsrError::Codec("invalid signed postponed state header".into()));
    };
    let mac_ok = std::iter::once(&ring.primary).chain(ring.fallbacks.iter()).fold(false, |acc, k| acc | constant_time_eq_32(&compute_ppr_mac(k, payload), &tag));
    if !mac_ok {
      return Err(SsrError::Codec("invalid postponed state signature".into()));
    }
    Self::from_bytes_with_limit(payload, max_bytes)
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
  fn take(&mut self, key: &str) -> Option<SuspFut> {
    self.slots.remove(key)
  }
}

fn shift_pos(pos: usize, start: usize, old_len: usize, new_len: usize) -> usize {
  if pos >= start + old_len { pos - old_len + new_len } else { pos }
}
fn shift_offsets(offsets: &mut [usize], start: usize, old_len: usize, new_len: usize) {
  for off in offsets {
    *off = shift_pos(*off, start, old_len, new_len);
  }
}
fn shift_spans(slots: &mut [PostponedSlot], start: usize, old_len: usize, new_len: usize) {
  for slot in slots {
    slot.prelude_span = (shift_pos(slot.prelude_span.0, start, old_len, new_len), shift_pos(slot.prelude_span.1, start, old_len, new_len));
  }
}
fn add_span_base(slots: &mut [PostponedSlot], base: usize) {
  for slot in slots {
    slot.prelude_span = (slot.prelude_span.0 + base, slot.prelude_span.1 + base);
  }
}
fn map_body_pos_through_splices(pos: usize, splices: &[(usize, usize, &str, bool)]) -> usize {
  let mut delta = 0isize;
  for &(s, e, rep, _) in splices {
    if pos < s {
      break;
    }
    if pos >= e {
      delta += rep.len() as isize - (e - s) as isize;
    }
  }
  (pos as isize + delta) as usize
}

struct PrerenderTrack<'a> {
  pre_offsets: Vec<usize>,
  head_offsets: Vec<usize>,
  body_offsets: Vec<usize>,
  out_offsets: Vec<usize>,
  slots: &'a mut [PostponedSlot],
  pre_slot_end: usize,
  body_slot_end: usize,
  used_splices: bool,
}
impl SpliceTrack for PrerenderTrack<'_> {
  fn on_pre_splice(&mut self, s: usize, old_len: usize, new_len: usize) {
    shift_offsets(&mut self.pre_offsets, s, old_len, new_len);
    shift_spans(&mut self.slots[..self.pre_slot_end], s, old_len, new_len);
  }
  fn on_body_splice(&mut self, s: usize, old_len: usize, new_len: usize) {
    shift_offsets(&mut self.body_offsets, s, old_len, new_len);
    shift_spans(&mut self.slots[self.pre_slot_end..self.body_slot_end], s, old_len, new_len);
  }
  fn on_join_pre(&mut self, head_base: usize, body_base: usize) {
    add_span_base(&mut self.slots[self.body_slot_end..], head_base);
    add_span_base(&mut self.slots[self.pre_slot_end..self.body_slot_end], body_base);
    self.out_offsets = Vec::with_capacity(self.pre_offsets.len() + self.head_offsets.len() + self.body_offsets.len());
    self.out_offsets.extend(&self.pre_offsets);
    self.out_offsets.extend(self.head_offsets.iter().map(|&o| head_base + o));
    self.out_offsets.extend(self.body_offsets.iter().map(|&o| body_base + o));
    self.used_splices = true;
  }
  fn on_final_splice(&mut self, s: usize, old_len: usize, new_len: usize) {
    shift_offsets(&mut self.out_offsets, s, old_len, new_len);
    shift_spans(self.slots, s, old_len, new_len);
  }
  fn on_doc_splices(&mut self, splices: &[(usize, usize, &str, bool)]) {
    self.out_offsets = Vec::with_capacity(self.body_offsets.len() + self.head_offsets.len());
    let (mut bi, mut delta, mut head_base) = (0usize, 0isize, 0usize);
    for &(s, e, rep, is_head) in splices {
      while bi < self.body_offsets.len() && self.body_offsets[bi] < s {
        self.out_offsets.push((self.body_offsets[bi] as isize + delta) as usize);
        bi += 1;
      }
      if is_head {
        head_base = (s as isize + delta) as usize;
        self.out_offsets.extend(self.head_offsets.iter().map(|&o| head_base + o));
      }
      while bi < self.body_offsets.len() && self.body_offsets[bi] < e {
        bi += 1;
      }
      delta += rep.len() as isize - (e - s) as isize;
    }
    while bi < self.body_offsets.len() {
      self.out_offsets.push((self.body_offsets[bi] as isize + delta) as usize);
      bi += 1;
    }
    for slot in &mut self.slots[..self.body_slot_end] {
      slot.prelude_span = (map_body_pos_through_splices(slot.prelude_span.0, splices), map_body_pos_through_splices(slot.prelude_span.1, splices));
    }
    add_span_base(&mut self.slots[self.body_slot_end..], head_base);
    self.used_splices = true;
  }
}

fn assemble_prerender_prelude(
  shell: HeadShell, (head_html, body): (String, String), attrs: &[AttrCollector; 2], (pre_offsets, head_offsets, body_offsets): (Vec<usize>, Vec<usize>, Vec<usize>), slots: &mut [PostponedSlot],
  (pre_slot_end, body_slot_end): (usize, usize), max_output_bytes: Option<usize>,
) -> Result<(String, Vec<usize>), SsrError> {
  let mut track = PrerenderTrack { pre_offsets, head_offsets, body_offsets, out_offsets: Vec::new(), slots, pre_slot_end, body_slot_end, used_splices: false };
  let (res, _) = assemble_with_root_attrs_tracked(shell, head_html, body, attrs, 0, max_output_bytes, &mut track)?;
  Ok((res, if track.used_splices { track.out_offsets } else { track.body_offsets }))
}

pub async fn prerender(html: Html) -> Result<PostponedState, SsrError> {
  prerender_with_options(html, &RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled)).await
}

pub async fn prerender_with_options(mut html: Html, opts: &RenderOptions) -> Result<PostponedState, SsrError> {
  check_aborted(opts.abort_signal.as_ref())?;
  let identifier_prefix = validate_identifier_prefix(opts.identifier_prefix.as_deref())?.to_owned();
  let to = make_to(opts);
  let shell_to = shell_timeout_to(to, opts);
  resolve_blocking_slice_inner(&mut html, opts, shell_to, true).await?;
  let (mut walk_state, mut has_island, mut head_keys, mut link_headers) = ((Vec::new(), HashSet::new(), 0u64), false, HeadKeySet::default(), Vec::new());
  let (mut pre_offsets, mut body_offsets, mut head_offsets, mut pre_slot_end, mut body_slot_end) = (Vec::new(), Vec::new(), Vec::new(), 0, 0);
  let mut budget = WalkBudget::new(0, opts.max_output_bytes, opts.max_suspense_boundaries);
  let (shell, head_html, mut body, root_attrs) = walk_body_then_head(
    html,
    None,
    (&mut budget, &mut has_island, &mut head_keys),
    &mut walk_state,
    (
      |(slots, seen_keys, nid), html, hs, body, hi, n, b| {
        let mut pw = PrerenderWalk::new(Some(hs), slots, seen_keys, nid, false, &identifier_prefix);
        walk_with_sink::<_, _, _, false>([html], body, hi, n, b, &mut pw, ());
        (pre_offsets, body_offsets, pre_slot_end, body_slot_end) = (pw.pre_nonce_offsets, pw.nonce_offsets, pw.pre_slot_count, slots.len());
      },
      |_, hoisted| {
        if opts.emit_link_headers {
          LinkHeaderSet::default().collect(Some(hoisted), &[], &[], |hdr| link_headers.push(hdr));
        }
        Ok(())
      },
      |(slots, seen_keys, nid), hoisted, hh, hi, n, b| {
        let mut hpw = PrerenderWalk::new(None, slots, seen_keys, nid, true, &identifier_prefix);
        walk_with_sink::<_, _, _, false>(hoisted, hh, hi, n, b, &mut hpw, ());
        head_offsets = hpw.nonce_offsets;
      },
    ),
  )?;
  let (mut slots, _, nid) = walk_state;
  let tail = find_closing_tail_start(&body).map(|idx| body.split_off(idx));
  let (prelude, nonce_offsets) =
    assemble_prerender_prelude(shell, (head_html, body), &root_attrs, (pre_offsets, head_offsets, body_offsets), &mut slots, (pre_slot_end, body_slot_end), opts.max_output_bytes)?;
  check_max_bytes(prelude.len().saturating_add(tail.as_deref().map_or(0, str::len)), opts.max_output_bytes)?;
  let emitted_bytes = prelude.len();
  let state = PostponedState { prelude, tail, slots, nonce_offsets, head_keys: head_keys.to_vec(), has_island, link_headers, emitted_bytes, next_id: nid, identifier_prefix };
  state.validate()?;
  Ok(state)
}

fn splice_prelude_nonces(prelude: &str, offsets: &[usize], nonce: Option<&str>, extra_cap: usize, max_bytes: Option<usize>) -> Result<String, SsrError> {
  let nonce_extra = nonce.map_or(0, |n| offsets.len().saturating_mul(n.len().saturating_add(9)));
  check_max_bytes(prelude.len().saturating_add(nonce_extra), max_bytes)?;
  let mut idx = 0;
  Ok(splice_slice_nonces(prelude, 0, prelude.len(), offsets, &mut idx, nonce, extra_cap))
}

fn splice_slice_nonces(src: &str, start: usize, end: usize, offsets: &[usize], nonce_idx: &mut usize, nonce: Option<&str>, extra_cap: usize) -> String {
  let mut seg_end_idx = *nonce_idx;
  while seg_end_idx < offsets.len() && offsets[seg_end_idx] <= end {
    seg_end_idx += 1;
  }
  let sub = &offsets[*nonce_idx..seg_end_idx];
  *nonce_idx = seg_end_idx;
  let Some(n) = nonce.filter(|_| !sub.is_empty()) else {
    let mut out = String::with_capacity((end - start).saturating_add(extra_cap));
    out.push_str(&src[start..end]);
    return out;
  };
  let mut out = String::with_capacity((end - start).saturating_add(sub.len().saturating_mul(n.len() + 9)).saturating_add(extra_cap));
  let mut prev = start;
  for &off in sub {
    out.push_str(&src[prev..off]);
    out.extend([" nonce=\"", n, "\""]);
    prev = off;
  }
  out.push_str(&src[prev..end]);
  out
}

fn split_prelude_with_spans(state: &PostponedState, nonce: Option<&str>, max_bytes: Option<usize>) -> Result<Vec<Seg>, SsrError> {
  let mut ordered: Vec<(usize, usize, u64)> = state.slots.iter().map(|s| (s.prelude_span.0, s.prelude_span.1, s.id)).collect();
  ordered.sort_unstable_by_key(|&(start, _, _)| start);
  let static_bytes: usize = ordered.iter().fold((0usize, 0usize), |(acc, cur), &(s, e, _)| (acc.saturating_add(s - cur), e)).0.saturating_add(state.prelude.len() - ordered.last().map_or(0, |x| x.1));
  let nonce_extra = nonce.map_or(0, |n| state.nonce_offsets.len().saturating_mul(n.len() + 9));
  let tail_len = state.tail.as_deref().map_or(0, str::len);
  check_max_bytes(static_bytes.saturating_add(nonce_extra).saturating_add(tail_len), max_bytes)?;

  let mut segs = Vec::with_capacity(ordered.len() * 2 + 2);
  let (mut cur, mut nonce_idx) = (0usize, 0usize);
  for (start, end, id) in ordered {
    if start > cur {
      segs.push(Seg::Html(splice_slice_nonces(&state.prelude, cur, start, &state.nonce_offsets, &mut nonce_idx, nonce, 0)));
    }
    segs.push(Seg::Slot(id));
    cur = end;
  }
  if cur < state.prelude.len() {
    segs.push(Seg::Html(splice_slice_nonces(&state.prelude, cur, state.prelude.len(), &state.nonce_offsets, &mut nonce_idx, nonce, 0)));
  }
  if let Some(t) = state.tail.as_deref().filter(|t| !t.is_empty()) {
    segs.push(Seg::Html(t.to_owned()));
  }
  Ok(segs)
}

fn collect_postponed_pending(state: &PostponedState, slots: &mut PostponedSlots, core: &mut StreamCore) -> Result<Vec<PendItem>, SsrError> {
  let nonce = valid_nonce(core.opts.nonce.as_deref());
  let mut pending = Vec::with_capacity(state.slots.len());
  for slot in &state.slots {
    let idx = slot_index(slot.id, core.base_id)?;
    if slot.is_head {
      slot_set(&mut core.head_slots, idx, ());
    }
    if slot.error_fallback_has_island {
      slot_set(&mut core.err_fb_islands, idx, ());
    }
    let fut = slots.take(&slot.key).unwrap_or_else(|| {
      let key = slot.key.clone();
      Box::pin(async move { Err(SsrError::from(format!("missing postponed slot: {key}"))) })
    });
    let err_fb = slot.error_fallback_html.as_deref().map(|h| splice_prelude_nonces(h, &slot.error_fallback_nonce_offsets, nonce, 0, core.opts.max_output_bytes).map(raw)).transpose()?;
    pending.push((slot.id, PendKind::Slot(err_fb, fut)));
  }
  Ok(pending)
}

impl StreamEngine {
  fn try_from_postponed(state: &PostponedState, mut slots: PostponedSlots, opts: RenderOptions, to: To) -> Result<Self, SsrError> {
    check_aborted(opts.abort_signal.as_ref())?;
    validate_bootstrap(&opts)?;
    let opt_prefix = validate_identifier_prefix(opts.identifier_prefix.as_deref())?;
    let id_prefix = if opt_prefix.is_empty() {
      state.identifier_prefix.clone()
    } else if opt_prefix != state.identifier_prefix {
      return Err(SsrError::from("identifier_prefix conflicts with postponed state"));
    } else {
      opt_prefix.to_owned()
    };
    if let Some(max) = opts.max_suspense_boundaries
      && state.slots.len() > max
    {
      return Err(limit_err("suspense boundaries", max));
    }
    let has_slots = !state.slots.is_empty();
    let has_island = state.has_island;
    let has_boot = opts.has_bootstrap();
    let streaming_mode = opts.streaming_mode;
    let needs_script = (has_slots && streaming_mode == StreamingMode::OutOfOrder) || has_island || has_boot || !state.nonce_offsets.is_empty();
    let nonce_policy = if needs_script { opts.nonce_policy } else { NoncePolicy::Disabled };
    let nonce = require_script_nonce(opts.nonce.as_deref(), nonce_policy)?.map(str::to_owned);
    let nonce_ref = nonce.as_deref();
    let mut core = StreamCore::from_owned(opts, 0, to, id_prefix);
    core.nid = state.next_id;
    core.head_keys = HeadKeySet::from_vec(state.head_keys.clone());
    if core.opts.emit_link_headers {
      for hdr in &state.link_headers {
        if core.emitted_links.insert(hdr.clone()) && core.opts.response.append_validated_link_header(hdr.clone()) {
          core.link_headers.push(hdr.clone());
        }
      }
      core.synthesize_links_with(None);
    }
    let boot = has_boot.then_some(&core.opts);
    if has_slots && streaming_mode == StreamingMode::InOrder {
      let segs = split_prelude_with_spans(state, nonce_ref, core.opts.max_output_bytes)?;
      let mut io = Box::<InOrderMode>::default();
      io.has_island = has_island;
      io.buffered_bytes = segs_bytes(&segs);
      check_max_bytes(io.buffered_bytes, core.opts.max_output_bytes)?;
      io.q = VecDeque::from(segs);
      let pending = collect_postponed_pending(state, &mut slots, &mut core)?;
      core.spawn(pending, None);
      return Ok(Self { core, mode: EngineMode::InOrder(io) });
    }
    let open = Self::make_script_open(nonce_ref);
    let tail_len = if has_slots { 0 } else { state.tail.as_deref().map_or(0, str::len) };
    let extra = (if has_slots { open.len() + SWAP_RUNTIME_BODY.len() + 9 } else { 0 }) + tail_scripts_extra(has_island, boot, nonce_ref) + tail_len;
    let mut init = splice_prelude_nonces(&state.prelude, &state.nonce_offsets, nonce_ref, extra, core.opts.max_output_bytes)?;
    Self::append_ooo_scripts(&mut core, &mut init, &open, has_slots, has_island, false);
    if !has_slots {
      if let Some(ref tail) = state.tail {
        init.push_str(tail);
      }
      core.account_bytes(init.len())?;
      return Ok(Self { core, mode: EngineMode::Ooo(OooMode { queued: (!init.is_empty()).then_some(Ok(init)), ..OooMode::default() }) });
    }
    let pending = collect_postponed_pending(state, &mut slots, &mut core)?;
    Self::finish_ooo_pending(core, init, state.tail.clone(), open, pending)
  }
}

pub fn resume(state: &PostponedState, slots: PostponedSlots, opts: RenderOptions) -> HtmlStream {
  let (to, cbs) = (make_to(&opts), opts.clone());
  stream_from_engine(StreamEngine::try_from_postponed(state, slots, opts, to), (&cbs,))
}

pub fn prepare_resume(state: &PostponedState, slots: PostponedSlots, opts: RenderOptions) -> Result<PreparedStream, SsrError> {
  let to = make_to(&opts);
  let eng = StreamEngine::try_from_postponed(state, slots, opts.clone(), to).map_err(|e| notify_prepare_err(&opts, e))?;
  Ok(PreparedStream::from_engine(eng, opts))
}
