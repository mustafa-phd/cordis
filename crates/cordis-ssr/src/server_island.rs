use crate::{
  error::SsrError,
  fragment::decode_postcard,
  html::Html,
  http::is_same_origin_path,
  response::{NoncePolicy, RenderOptions, ResponseMeta, SsrHeaderSink},
  stream::render_to_string_with_options,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{
  ChaCha20Poly1305, Nonce,
  aead::{Aead, KeyInit, Payload},
};
use cordis_integrity::{FxHashMap, SymmetricKey, SymmetricKeyRing};
use futures_util::future::BoxFuture;
use serde::de::DeserializeOwned;
use std::{borrow::Cow, fmt, future::Future, prelude::v1::*, sync::Arc, time::Duration};

/// Default same-origin endpoint prefix for deferred Server Islands.
pub const DEFAULT_SERVER_ISLAND_BASE_PATH: &str = "/_server-islands";
/// Default maximum decrypted `postcard` props + slots payload size (64 KiB).
pub const DEFAULT_MAX_SERVER_ISLAND_PROPS_BYTES: usize = 64 * 1024;
/// Default capability token lifetime for streaming Server Island renders (5 minutes).
pub const DEFAULT_SERVER_ISLAND_TTL: Duration = Duration::from_secs(300);
/// Standard HTTP request header name for transporting Server Island capability tokens out of URLs.
pub const SERVER_ISLAND_PROPS_HEADER: &str = "x-cordis-island-props";

/// 32-byte symmetric encryption key for Server Island props.
pub type ServerIslandKey = SymmetricKey;
/// Primary encryption key plus fallback decryption keys for zero-downtime Server Island key rotation.
pub type ServerIslandKeyRing = SymmetricKeyRing;

const ENVELOPE_VERSION: u8 = 2;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const OVERHEAD_LEN: usize = 1 + NONCE_LEN + TAG_LEN;
const V2_PLAIN_HEADER_LEN: usize = 8 + 4 + 4;
const KEY_DOMAIN: &[u8] = b"cordis-ssr:server-island-key:v1";
const AAD_PREFIX_V2: &[u8] = b"cordis-ssr:server-island:v2\0";
const MAX_ISLAND_NAME_LEN: usize = 128;
const MAX_SLOTS_COUNT: usize = 64;

#[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
#[inline]
pub(crate) fn try_now_epoch_secs() -> Result<u64, SsrError> {
  std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).map_err(|_| SsrError::Codec("system clock before UNIX epoch".into()))
}

#[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
#[inline]
pub(crate) fn try_now_epoch_secs() -> Result<u64, SsrError> {
  Err(SsrError::Codec("non-WASI wasm32 has no wall clock; use decrypt_server_island_props_at with an explicit timestamp".into()))
}

#[inline]
pub(crate) fn compute_expiry_secs(now_secs: u64, ttl: Duration) -> u64 {
  let secs = ttl.as_secs().saturating_add(u64::from(ttl.subsec_nanos() > 0));
  now_secs.saturating_add(secs)
}

#[inline]
pub(crate) const fn encrypted_server_island_payload_len(payload_len: usize) -> usize {
  let raw_len = payload_len.saturating_add(OVERHEAD_LEN + V2_PLAIN_HEADER_LEN);
  let (q, r) = (raw_len / 3, raw_len % 3);
  q.saturating_mul(4).saturating_add(if r == 0 { 0 } else { r + 1 })
}

#[inline]
const fn max_server_island_token_bytes(max_props_bytes: usize) -> usize {
  encrypted_server_island_payload_len(max_props_bytes.saturating_add(MAX_SLOTS_COUNT * 8))
}

/// Returns `true` when `name` is a safe single URL path segment for a Server Island.
pub fn is_valid_server_island_name(name: &str) -> bool {
  !name.is_empty() && name.len() <= MAX_ISLAND_NAME_LEN && name != "." && name != ".." && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub(crate) fn resolve_server_island_endpoint(base_path: &str, name: &str, override_endpoint: Option<&str>) -> Result<String, SsrError> {
  if !is_valid_server_island_name(name) {
    return Err(SsrError::Codec("invalid server island name".into()));
  }
  if let Some(ep) = override_endpoint {
    let ep = ep.trim();
    if !is_same_origin_path(ep) || ep.contains('?') || ep.contains('#') {
      return Err(SsrError::Codec("invalid server island endpoint".into()));
    }
    return Ok(ep.to_owned());
  }
  let base = base_path.trim();
  if !is_same_origin_path(base) || base.contains('?') || base.contains('#') {
    return Err(SsrError::Codec("invalid server island base path".into()));
  }
  let trimmed = base.trim_end_matches('/');
  let mut out = String::with_capacity(trimmed.len() + 1 + name.len());
  out.push_str(trimmed);
  out.push('/');
  out.push_str(name);
  Ok(out)
}

#[inline]
fn derive_aead_cipher(key: &SymmetricKey) -> ChaCha20Poly1305 {
  let derived = key.keyed_hash(KEY_DOMAIN);
  ChaCha20Poly1305::new(derived.as_bytes().into())
}

#[inline]
fn build_aad(prefix: &[u8], island_name: &str) -> Vec<u8> {
  let mut aad = Vec::with_capacity(prefix.len() + island_name.len());
  aad.extend_from_slice(prefix);
  aad.extend_from_slice(island_name.as_bytes());
  aad
}

#[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
fn fill_nonce(nonce: &mut [u8; NONCE_LEN]) -> Result<(), SsrError> {
  getrandom::fill(nonce).map_err(|e| SsrError::from(format!("OS CSPRNG failed: {e}")))
}

#[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
fn fill_nonce(_nonce: &mut [u8; NONCE_LEN]) -> Result<(), SsrError> {
  Err(SsrError::from("non-WASI wasm32 has no OS CSPRNG for server island prop encryption"))
}

/// Authenticated static slot HTML rendered inside the parent shell and forwarded to a deferred Server Island handler.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerIslandSlots {
  slots: Vec<(String, String)>,
}

impl ServerIslandSlots {
  /// Creates an empty slot map.
  pub fn new() -> Self {
    Self::default()
  }
  /// Returns the default (`"default"`) slot as an [`Html`] node, if present.
  pub fn default_slot(&self) -> Option<Html> {
    self.get("default")
  }
  /// Returns the named slot as an [`Html`] node, if present.
  pub fn get(&self, name: &str) -> Option<Html> {
    self.get_html(name).map(|h| Html::Raw(Cow::Owned(h.to_owned())))
  }
  /// Returns the raw authenticated HTML string for `name`, if present.
  pub fn get_html(&self, name: &str) -> Option<&str> {
    self.slots.iter().rev().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
  }
  /// Iterates over all `(name, html)` slot entries.
  pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
    self.slots.iter().map(|(k, v)| (k.as_str(), v.as_str()))
  }
  /// Returns the number of slots.
  #[inline]
  pub fn len(&self) -> usize {
    self.slots.len()
  }
  /// Returns `true` if no slots were attached.
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.slots.is_empty()
  }
}

pub(crate) fn encode_v2_plaintext(props: &[u8], slots: &[(String, String)], expires_at_epoch_secs: Option<u64>) -> Result<Vec<u8>, SsrError> {
  if slots.len() > MAX_SLOTS_COUNT {
    return Err(SsrError::Limit(format!("server island slots exceed max ({MAX_SLOTS_COUNT})")));
  }
  let props_len = u32::try_from(props.len()).map_err(|_| SsrError::Limit("server island props too large".into()))?;
  let mut total = V2_PLAIN_HEADER_LEN.saturating_add(props.len());
  for (k, v) in slots {
    total = total.saturating_add(8).saturating_add(k.len()).saturating_add(v.len());
  }
  let mut pt = Vec::with_capacity(total);
  pt.extend_from_slice(&expires_at_epoch_secs.unwrap_or(0).to_le_bytes());
  pt.extend_from_slice(&props_len.to_le_bytes());
  pt.extend_from_slice(props);
  pt.extend_from_slice(&(slots.len() as u32).to_le_bytes());
  for (k, v) in slots {
    let kl = u32::try_from(k.len()).map_err(|_| SsrError::Limit("server island slot name too large".into()))?;
    let vl = u32::try_from(v.len()).map_err(|_| SsrError::Limit("server island slot HTML too large".into()))?;
    pt.extend_from_slice(&kl.to_le_bytes());
    pt.extend_from_slice(k.as_bytes());
    pt.extend_from_slice(&vl.to_le_bytes());
    pt.extend_from_slice(v.as_bytes());
  }
  Ok(pt)
}

#[inline]
fn take_bytes<'a>(rem: &mut &'a [u8], len: usize, err: &'static str) -> Result<&'a [u8], SsrError> {
  let (head, tail) = rem.split_at_checked(len).ok_or_else(|| SsrError::Codec(err.into()))?;
  *rem = tail;
  Ok(head)
}

#[inline]
fn take_u32_le(rem: &mut &[u8], err: &'static str) -> Result<u32, SsrError> {
  let bytes: [u8; 4] = take_bytes(rem, 4, err)?.try_into().map_err(|_| SsrError::Codec(err.into()))?;
  Ok(u32::from_le_bytes(bytes))
}

#[inline]
fn take_len_prefixed_utf8(rem: &mut &[u8], len_err: &'static str, body_err: &'static str, utf8_err: &'static str) -> Result<String, SsrError> {
  let len = usize::try_from(take_u32_le(rem, len_err)?).map_err(|_| SsrError::Codec(body_err.into()))?;
  let slice = take_bytes(rem, len, body_err)?;
  std::str::from_utf8(slice).map(str::to_owned).map_err(|_| SsrError::Codec(utf8_err.into()))
}

fn decode_v2_plaintext(pt: &[u8], max_bytes: usize, now_secs: u64) -> Result<(Vec<u8>, ServerIslandSlots), SsrError> {
  if pt.len() < V2_PLAIN_HEADER_LEN {
    return Err(SsrError::Codec("truncated server island v2 payload".into()));
  }
  let mut rem = pt;
  let exp_bytes: [u8; 8] = take_bytes(&mut rem, 8, "truncated server island v2 payload")?.try_into().map_err(|_| SsrError::Codec("truncated server island v2 payload".into()))?;
  let exp_secs = u64::from_le_bytes(exp_bytes);
  if exp_secs != 0 && now_secs >= exp_secs {
    return Err(SsrError::Codec("server island token expired".into()));
  }
  let props_len = usize::try_from(take_u32_le(&mut rem, "corrupt server island props length")?).map_err(|_| SsrError::Codec("corrupt server island props length".into()))?;
  if props_len > max_bytes {
    return Err(SsrError::Limit(format!("server island props exceed max ({max_bytes}) bytes")));
  }
  let props = take_bytes(&mut rem, props_len, "corrupt server island props bounds")?.to_vec();
  let slot_count = usize::try_from(take_u32_le(&mut rem, "corrupt server island props bounds")?).map_err(|_| SsrError::Limit(format!("server island slots exceed max ({MAX_SLOTS_COUNT})")))?;
  if slot_count > MAX_SLOTS_COUNT {
    return Err(SsrError::Limit(format!("server island slots exceed max ({MAX_SLOTS_COUNT})")));
  }
  let mut slots = Vec::with_capacity(slot_count);
  let mut payload_bytes = props_len;
  for _ in 0..slot_count {
    let name = take_len_prefixed_utf8(&mut rem, "truncated server island slot name length", "truncated server island slot name", "non-utf8 server island slot name")?;
    let html = take_len_prefixed_utf8(&mut rem, "truncated server island slot html", "truncated server island slot html", "non-utf8 server island slot html")?;
    payload_bytes = payload_bytes.saturating_add(name.len()).saturating_add(html.len());
    if payload_bytes > max_bytes {
      return Err(SsrError::Limit(format!("server island props exceed max ({max_bytes}) bytes")));
    }
    slots.push((name, html));
  }
  if !rem.is_empty() {
    return Err(SsrError::Codec("trailing bytes in server island v2 payload".into()));
  }
  Ok((props, ServerIslandSlots { slots }))
}

pub(crate) fn encrypt_server_island_payload(
  key: impl AsRef<SymmetricKey>, island_name: &str, props: &[u8], slots: &[(String, String)], expires_at_epoch_secs: Option<u64>,
) -> Result<String, SsrError> {
  if !is_valid_server_island_name(island_name) {
    return Err(SsrError::Codec("invalid server island name".into()));
  }
  let pt = encode_v2_plaintext(props, slots, expires_at_epoch_secs)?;
  let mut nonce_bytes = [0u8; NONCE_LEN];
  fill_nonce(&mut nonce_bytes)?;
  let cipher = derive_aead_cipher(key.as_ref());
  let aad = build_aad(AAD_PREFIX_V2, island_name);
  let ct = cipher.encrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: &pt, aad: &aad }).map_err(|_| SsrError::Codec("failed to encrypt server island props".into()))?;
  let mut envelope = Vec::with_capacity(1 + NONCE_LEN + ct.len());
  envelope.push(ENVELOPE_VERSION);
  envelope.extend_from_slice(&nonce_bytes);
  envelope.extend_from_slice(&ct);
  Ok(URL_SAFE_NO_PAD.encode(envelope))
}

/// Encrypts `postcard`-encoded Server Island props with ChaCha20-Poly1305 (no expiry), binding the
/// format version and `island_name` as associated data (AAD), and returns a base64url token.
pub fn encrypt_server_island_props(key: impl AsRef<SymmetricKey>, island_name: &str, props: &[u8]) -> Result<String, SsrError> {
  encrypt_server_island_payload(key, island_name, props, &[], None)
}

/// Encrypts `postcard`-encoded Server Island props with an optional UNIX epoch-second expiry
/// timestamp (`expires_at_epoch_secs`), authenticated inside the ChaCha20-Poly1305 envelope.
pub fn encrypt_server_island_props_with_expiry(key: impl AsRef<SymmetricKey>, island_name: &str, props: &[u8], expires_at_epoch_secs: Option<u64>) -> Result<String, SsrError> {
  encrypt_server_island_payload(key, island_name, props, &[], expires_at_epoch_secs)
}

/// Decrypts and authenticates a base64url Server Island token across `ring` at `now_epoch_secs`,
/// returning both the raw `postcard` props and any authenticated [`ServerIslandSlots`].
pub fn decrypt_server_island_payload_at(ring: &SymmetricKeyRing, island_name: &str, token: &str, max_bytes: usize, now_epoch_secs: u64) -> Result<(Vec<u8>, ServerIslandSlots), SsrError> {
  if !is_valid_server_island_name(island_name) {
    return Err(SsrError::Codec("invalid server island name".into()));
  }
  if token.len() > max_server_island_token_bytes(max_bytes) {
    return Err(SsrError::Limit(format!("server island props exceed max ({max_bytes}) bytes")));
  }
  let raw = URL_SAFE_NO_PAD.decode(token).map_err(|_| SsrError::Codec("invalid base64url server island props".into()))?;
  if raw.len() < OVERHEAD_LEN {
    return Err(SsrError::Codec("truncated server island props envelope".into()));
  }
  if raw[0] != ENVELOPE_VERSION {
    return Err(SsrError::Codec("unsupported server island props version".into()));
  }
  let nonce = Nonce::from_slice(&raw[1..1 + NONCE_LEN]);
  let ct = &raw[1 + NONCE_LEN..];
  let aad = build_aad(AAD_PREFIX_V2, island_name);
  for key in ring.iter() {
    let cipher = derive_aead_cipher(key);
    if let Ok(pt) = cipher.decrypt(nonce, Payload { msg: ct, aad: &aad }) {
      return decode_v2_plaintext(&pt, max_bytes, now_epoch_secs);
    }
  }
  Err(SsrError::Codec("invalid or undecryptable server island props".into()))
}

/// Decrypts and authenticates a base64url Server Island props token across `ring` at `now_epoch_secs`.
pub fn decrypt_server_island_props_at(ring: &SymmetricKeyRing, island_name: &str, token: &str, max_bytes: usize, now_epoch_secs: u64) -> Result<Vec<u8>, SsrError> {
  decrypt_server_island_payload_at(ring, island_name, token, max_bytes, now_epoch_secs).map(|(p, _)| p)
}

/// Decrypts and authenticates a base64url Server Island props token across `ring` (primary
/// then fallback keys), verifying the format version, expiry, `island_name` AAD, and `max_bytes` bound.
pub fn decrypt_server_island_props(ring: &SymmetricKeyRing, island_name: &str, token: &str, max_bytes: usize) -> Result<Vec<u8>, SsrError> {
  decrypt_server_island_props_at(ring, island_name, token, max_bytes, try_now_epoch_secs()?)
}

type ServerIslandHandler = Arc<dyn Fn(&[u8], usize, ServerIslandSlots, ResponseMeta) -> BoxFuture<'static, Result<Html, SsrError>> + Send + Sync>;

/// Rendered Server Island HTML fragment along with its per-island [`ResponseMeta`] and CSP nonce metadata.
#[derive(Debug, Clone)]
pub struct ServerIslandResponse {
  pub html: String,
  pub meta: ResponseMeta,
  pub nonce: Option<String>,
  pub nonce_policy: NoncePolicy,
}

impl ServerIslandResponse {
  /// Applies the island's [`ResponseMeta`] and HTML security headers (including CSP) to `sink`.
  pub fn apply_response_headers_to(&self, sink: &mut (impl SsrHeaderSink + ?Sized)) {
    let mut opts = RenderOptions::new().with_nonce_policy(self.nonce_policy).with_response_meta(self.meta.clone());
    opts.nonce = self.nonce.clone();
    opts.apply_response_headers_to(sink);
  }
}

/// Framework-agnostic O(1) registry for deferred Server Island handlers.
#[derive(Clone)]
pub struct ServerIslandRegistry {
  keys: Option<SymmetricKeyRing>,
  handlers: FxHashMap<Cow<'static, str>, ServerIslandHandler>,
  max_props_bytes: usize,
  render_options: RenderOptions,
}

impl Default for ServerIslandRegistry {
  fn default() -> Self {
    Self::new()
  }
}

impl fmt::Debug for ServerIslandRegistry {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ServerIslandRegistry").field("has_keys", &self.keys.is_some()).field("handlers", &self.handlers.len()).field("max_props_bytes", &self.max_props_bytes).finish()
  }
}

impl ServerIslandRegistry {
  /// Creates an empty registry with default bounded props limit (64 KiB) and `NoncePolicy::Disabled`.
  pub fn new() -> Self {
    Self { keys: None, handlers: FxHashMap::default(), max_props_bytes: DEFAULT_MAX_SERVER_ISLAND_PROPS_BYTES, render_options: RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled) }
  }

  /// Configures the [`SymmetricKeyRing`] used to decrypt incoming props (and encrypt nested server islands).
  pub fn with_keys(mut self, keys: impl Into<SymmetricKeyRing>) -> Self {
    self.keys = Some(keys.into());
    self
  }

  /// Configures the maximum decrypted `postcard` props size in bytes.
  pub fn with_max_props_bytes(mut self, max_bytes: usize) -> Self {
    self.max_props_bytes = max_bytes;
    self
  }

  /// Returns the exact maximum encoded base64url token size in bytes permitted by this registry.
  #[inline]
  pub fn max_token_bytes(&self) -> usize {
    max_server_island_token_bytes(self.max_props_bytes)
  }

  /// Configures base [`RenderOptions`] used when rendering fragment HTML.
  pub fn with_render_options(mut self, opts: RenderOptions) -> Self {
    self.render_options = opts;
    self
  }

  /// Registers an async handler for `name` with typed `postcard` props `P`.
  pub fn register<P, F, Fut>(&mut self, name: impl Into<Cow<'static, str>>, handler: F) -> Result<&mut Self, SsrError>
  where
    P: DeserializeOwned + Send + 'static,
    F: Fn(P, ResponseMeta) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Html, SsrError>> + Send + 'static,
  {
    self.register_with_slots(name, move |props: P, _slots: ServerIslandSlots, meta: ResponseMeta| handler(props, meta))
  }

  /// Registers an async handler for `name` receiving typed `postcard` props `P` and authenticated [`ServerIslandSlots`].
  pub fn register_with_slots<P, F, Fut>(&mut self, name: impl Into<Cow<'static, str>>, handler: F) -> Result<&mut Self, SsrError>
  where
    P: DeserializeOwned + Send + 'static,
    F: Fn(P, ServerIslandSlots, ResponseMeta) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Html, SsrError>> + Send + 'static,
  {
    let name = name.into();
    if !is_valid_server_island_name(&name) {
      return Err(SsrError::Codec("invalid server island name".into()));
    }
    let handler = Arc::new(handler);
    let wrapped: ServerIslandHandler = Arc::new(move |raw_props: &[u8], max_bytes: usize, slots: ServerIslandSlots, meta: ResponseMeta| {
      let decoded = decode_postcard::<P>(raw_props, max_bytes);
      let h = Arc::clone(&handler);
      Box::pin(async move {
        let props = decoded?;
        h(props, slots, meta).await
      })
    });
    self.handlers.insert(name, wrapped);
    Ok(self)
  }

  /// Returns `true` if a handler is registered for `name`.
  #[inline]
  pub fn contains(&self, name: &str) -> bool {
    self.handlers.contains_key(name)
  }

  /// Returns the number of registered handlers.
  #[inline]
  pub fn len(&self) -> usize {
    self.handlers.len()
  }

  /// Returns `true` when no handlers are registered.
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.handlers.is_empty()
  }

  /// Dispatches `name` in O(1), decrypting `encrypted_props`, running the handler,
  /// and rendering the resulting fragment HTML with default registry render options.
  pub async fn render(&self, name: &str, encrypted_props: Option<&str>) -> Result<ServerIslandResponse, SsrError> {
    self.render_with_options(name, encrypted_props, &self.render_options).await
  }

  /// Dispatches `name` in O(1) with explicit per-request [`RenderOptions`].
  pub async fn render_with_options(&self, name: &str, encrypted_props: Option<&str>, opts: &RenderOptions) -> Result<ServerIslandResponse, SsrError> {
    let Some(handler) = self.handlers.get(name) else {
      return Err(SsrError::Codec(format!("unknown server island: {name}")));
    };
    let keys = self.keys.as_ref().or(opts.server_island_keys.as_ref());
    let (raw_props, slots) = match (keys, encrypted_props.filter(|s| !s.is_empty())) {
      (Some(ring), Some(token)) => decrypt_server_island_payload_at(ring, name, token, self.max_props_bytes, try_now_epoch_secs()?)?,
      (Some(_), None) => return Err(SsrError::Codec("missing server island capability token".into())),
      (None, Some(_)) => return Err(SsrError::Codec("server island keys not configured".into())),
      (None, None) => (Vec::new(), ServerIslandSlots::default()),
    };
    let mut req_opts = opts.clone();
    if req_opts.nonce.is_none() {
      req_opts.nonce = req_opts.try_resolve_nonce()?;
    } else {
      req_opts.validate_nonce()?;
    }
    let meta = ResponseMeta::new();
    let html_node = handler(&raw_props, self.max_props_bytes, slots, meta.clone()).await?;
    req_opts.response = meta.clone();
    if req_opts.server_island_keys.is_none() {
      req_opts.server_island_keys = self.keys.clone();
    }
    let html = render_to_string_with_options(html_node, &req_opts).await?;
    Ok(ServerIslandResponse { html, meta, nonce: req_opts.nonce, nonce_policy: req_opts.nonce_policy })
  }
}
