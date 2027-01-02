use crate::{
  error::SsrError,
  fragment::decode_postcard,
  html::{Html, h},
  http::{is_same_origin_path, is_valid_http_field_value},
  response::{NoncePolicy, ResponseMeta, is_safe_redirect_location},
};
use cordis_integrity::FxHashMap;
use futures_util::future::BoxFuture;
use serde::de::DeserializeOwned;
use std::{fmt, future::Future, prelude::v1::*, sync::Arc};

/// Default same-origin endpoint prefix for SSR Server Actions.
pub const DEFAULT_SERVER_ACTION_BASE_PATH: &str = "/_actions";
/// Default maximum request body size accepted by an [`ActionRegistry`] (256 KiB).
pub const DEFAULT_MAX_ACTION_BODY_BYTES: usize = 256 * 1024;
/// Default maximum number of form fields parsed by [`FormData`].
pub const DEFAULT_MAX_FORM_FIELDS: usize = 1024;
/// Standard HTTP request header signaling an enhanced (fetch/JSON) Server Action invocation.
pub const SERVER_ACTION_ID_HEADER: &str = "x-cordis-action";

const MAX_ACTION_NAME_LEN: usize = 128;
const FORM_INDEX_THRESHOLD: usize = 8;

/// Returns `true` if `name` is a valid Server Action identifier (`1..=128` ASCII `[A-Za-z0-9._-]`,
/// no leading `.`, no `..`).
#[inline]
pub fn is_valid_action_name(name: &str) -> bool {
  !name.is_empty() && name.len() <= MAX_ACTION_NAME_LEN && !name.starts_with('.') && !name.contains("..") && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Builds the same-origin endpoint URL for `name` under `base_path`.
pub fn action_url(base_path: &str, name: &str) -> Result<String, SsrError> {
  if !is_valid_action_name(name) {
    return Err(SsrError::Codec("invalid server action name".into()));
  }
  if !is_same_origin_path(base_path) {
    return Err(SsrError::Codec("server action base path must be a safe same-origin path".into()));
  }
  let trimmed = base_path.trim_end_matches('/');
  if trimmed.is_empty() { Ok(format!("/{name}")) } else { Ok(format!("{trimmed}/{name}")) }
}

/// Renders a progressive-enhancement `<form method="post">` targeting `name` at [`DEFAULT_SERVER_ACTION_BASE_PATH`].
pub fn action_form(name: &str, children: impl Into<Html>) -> Html {
  action_form_at(DEFAULT_SERVER_ACTION_BASE_PATH, name, None, children)
}

/// Renders a progressive-enhancement `<form method="post">` with a hidden CSRF token input.
pub fn action_form_with_csrf(name: &str, csrf_field: &str, csrf_token: &str, children: impl Into<Html>) -> Html {
  action_form_at(DEFAULT_SERVER_ACTION_BASE_PATH, name, Some((csrf_field, csrf_token)), children)
}

/// Renders a progressive-enhancement `<form method="post">` targeting `name` under `base_path`,
/// optionally including a hidden CSRF `<input>` element.
pub fn action_form_at(base_path: &str, name: &str, csrf_token: Option<(&str, &str)>, children: impl Into<Html>) -> Html {
  let action = action_url(base_path, name).unwrap_or_else(|_| DEFAULT_SERVER_ACTION_BASE_PATH.to_owned());
  let mut form = h("form").attr("method", "post").attr("action", action).attr("data-action", name.to_owned());
  if let Some((field, token)) = csrf_token {
    form = form.child(h("input").attr("type", "hidden").attr("name", field.to_owned()).attr("value", token.to_owned()));
  }
  form.child(children)
}

/// Parsed `application/x-www-form-urlencoded` form fields.
#[derive(Debug, Clone, Default)]
pub struct FormData {
  fields: Vec<(String, String)>,
  index: Option<FxHashMap<String, Vec<usize>>>,
  raw_bytes: usize,
}

impl PartialEq for FormData {
  fn eq(&self, other: &Self) -> bool {
    self.fields == other.fields
  }
}

impl Eq for FormData {}

impl FormData {
  fn build_index(fields: &[(String, String)]) -> Option<FxHashMap<String, Vec<usize>>> {
    if fields.len() <= FORM_INDEX_THRESHOLD {
      return None;
    }
    let mut index: FxHashMap<String, Vec<usize>> = FxHashMap::with_capacity_and_hasher(fields.len(), Default::default());
    for (i, (k, _)) in fields.iter().enumerate() {
      index.entry(k.clone()).or_default().push(i);
    }
    Some(index)
  }

  /// Parses an `application/x-www-form-urlencoded` byte slice, capping at [`DEFAULT_MAX_FORM_FIELDS`].
  pub fn parse(bytes: &[u8]) -> Self {
    Self::parse_capped(bytes, DEFAULT_MAX_FORM_FIELDS)
  }

  /// Parses an `application/x-www-form-urlencoded` byte slice, returning an error if the number of
  /// fields exceeds `max_fields`.
  pub fn try_parse(bytes: &[u8], max_fields: usize) -> Result<Self, ActionError> {
    if bytes.is_empty() {
      return Ok(Self::default());
    }
    let mut fields = Vec::new();
    for pair in bytes.split(|&b| b == b'&') {
      if pair.is_empty() {
        continue;
      }
      if fields.len() >= max_fields {
        return Err(ActionError::bad_request("too many form fields"));
      }
      let (k, v) = match pair.iter().position(|&b| b == b'=') {
        Some(pos) => (&pair[..pos], &pair[pos + 1..]),
        None => (pair, &[][..]),
      };
      fields.push((decode_form_component(k), decode_form_component(v)));
    }
    let index = Self::build_index(&fields);
    Ok(Self { fields, index, raw_bytes: bytes.len() })
  }

  fn parse_capped(bytes: &[u8], max_fields: usize) -> Self {
    if bytes.is_empty() {
      return Self::default();
    }
    let mut fields = Vec::new();
    for pair in bytes.split(|&b| b == b'&') {
      if pair.is_empty() {
        continue;
      }
      if fields.len() >= max_fields {
        break;
      }
      let (k, v) = match pair.iter().position(|&b| b == b'=') {
        Some(pos) => (&pair[..pos], &pair[pos + 1..]),
        None => (pair, &[][..]),
      };
      fields.push((decode_form_component(k), decode_form_component(v)));
    }
    let index = Self::build_index(&fields);
    Self { fields, index, raw_bytes: bytes.len() }
  }

  /// Creates [`FormData`] from an existing list of key-value pairs.
  pub fn from_pairs(fields: Vec<(String, String)>) -> Self {
    let raw_bytes = fields.iter().fold(0usize, |acc, (k, v)| acc.saturating_add(k.len()).saturating_add(v.len()));
    let index = Self::build_index(&fields);
    Self { fields, index, raw_bytes }
  }

  /// Returns the approximate encoded byte length of this form payload.
  #[inline]
  pub fn byte_len(&self) -> usize {
    self.raw_bytes
  }

  /// Returns the first value associated with `key`.
  #[inline]
  pub fn get(&self, key: &str) -> Option<&str> {
    if let Some(ref index) = self.index {
      return index.get(key).and_then(|idxs| idxs.first()).and_then(|&i| self.fields.get(i)).map(|(_, v)| v.as_str());
    }
    self.fields.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
  }

  /// Iterates over all values associated with `key`.
  pub fn get_all<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    enum Iter<'a> {
      Indexed { fields: &'a [(String, String)], indices: std::slice::Iter<'a, usize> },
      Linear { iter: std::slice::Iter<'a, (String, String)>, key: &'a str },
    }
    impl<'a> Iterator for Iter<'a> {
      type Item = &'a str;
      fn next(&mut self) -> Option<Self::Item> {
        match self {
          Self::Indexed { fields, indices } => indices.next().and_then(|&i| fields.get(i)).map(|(_, v)| v.as_str()),
          Self::Linear { iter, key } => iter.find(|(k, _)| k == *key).map(|(_, v)| v.as_str()),
        }
      }
    }
    if let Some(ref index) = self.index {
      let indices = index.get(key).map_or(&[][..], Vec::as_slice).iter();
      Iter::Indexed { fields: &self.fields, indices }
    } else {
      Iter::Linear { iter: self.fields.iter(), key }
    }
  }

  /// Returns all parsed `(key, value)` pairs in order.
  #[inline]
  pub fn fields(&self) -> &[(String, String)] {
    &self.fields
  }

  /// Returns the number of fields.
  #[inline]
  pub fn len(&self) -> usize {
    self.fields.len()
  }

  /// Returns `true` if there are no fields.
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.fields.is_empty()
  }
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
  match b {
    b'0'..=b'9' => Some(b - b'0'),
    b'a'..=b'f' => Some(b - b'a' + 10),
    b'A'..=b'F' => Some(b - b'A' + 10),
    _ => None,
  }
}

fn decode_form_component(raw: &[u8]) -> String {
  let mut out = Vec::with_capacity(raw.len());
  let mut i = 0;
  while i < raw.len() {
    match raw[i] {
      b'+' => {
        out.push(b' ');
        i += 1;
      }
      b'%' if i + 2 < raw.len() => {
        if let (Some(hi), Some(lo)) = (hex_nibble(raw[i + 1]), hex_nibble(raw[i + 2])) {
          out.push((hi << 4) | lo);
          i += 3;
        } else {
          out.push(b'%');
          i += 1;
        }
      }
      b => {
        out.push(b);
        i += 1;
      }
    }
  }
  String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// Decoded or raw request payload passed to an [`ActionRegistry`] handler.
#[derive(Debug)]
pub enum ActionPayload<'a> {
  Form(FormData),
  Json(&'a [u8]),
  Postcard(&'a [u8]),
  Bytes(&'a [u8]),
}

/// Structured error returned by a Server Action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionError {
  pub status: u16,
  pub code: Option<String>,
  pub message: String,
  pub fields: Vec<(String, String)>,
}

impl ActionError {
  /// Creates an error with an explicit HTTP status code and message.
  pub fn custom(status: u16, message: impl Into<String>) -> Self {
    Self { status, code: None, message: message.into(), fields: Vec::new() }
  }

  pub fn bad_request(message: impl Into<String>) -> Self {
    Self::custom(400, message).with_code("BAD_REQUEST")
  }

  pub fn unauthorized(message: impl Into<String>) -> Self {
    Self::custom(401, message).with_code("UNAUTHORIZED")
  }

  pub fn forbidden(message: impl Into<String>) -> Self {
    Self::custom(403, message).with_code("FORBIDDEN")
  }

  pub fn not_found(message: impl Into<String>) -> Self {
    Self::custom(404, message).with_code("NOT_FOUND")
  }

  pub fn conflict(message: impl Into<String>) -> Self {
    Self::custom(409, message).with_code("CONFLICT")
  }

  pub fn unprocessable(message: impl Into<String>) -> Self {
    Self::custom(422, message).with_code("UNPROCESSABLE_ENTITY")
  }

  pub fn validation(message: impl Into<String>, fields: Vec<(String, String)>) -> Self {
    Self { status: 422, code: Some("VALIDATION_ERROR".into()), message: message.into(), fields }
  }

  pub fn internal(message: impl Into<String>) -> Self {
    Self::custom(500, message).with_code("INTERNAL_ERROR")
  }

  pub fn with_code(mut self, code: impl Into<String>) -> Self {
    self.code = Some(code.into());
    self
  }

  pub fn with_field(mut self, field: impl Into<String>, error: impl Into<String>) -> Self {
    self.fields.push((field.into(), error.into()));
    self
  }
}

impl fmt::Display for ActionError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    if let Some(ref code) = self.code { write!(f, "{code}: {}", self.message) } else { f.write_str(&self.message) }
  }
}

impl std::error::Error for ActionError {}

/// Outcome produced by a Server Action handler.
pub enum ActionOutcome {
  /// Raw UTF-8 JSON payload bytes.
  Data(Vec<u8>),
  /// Rendered HTML (may contain Suspense boundaries for streaming).
  Html(Html),
  /// HTTP redirect (defaults to `303 See Other` for progressive-enhancement POST-redirect-GET).
  Redirect { location: String, status: u16 },
  /// Empty success outcome (`204 No Content` for form submit, `{"ok":true}` for enhanced fetch).
  Empty,
}

impl ActionOutcome {
  /// Creates a `303 See Other` redirect outcome. Rejects header-unsafe locations.
  pub fn redirect(location: impl Into<String>) -> Result<Self, ActionError> {
    Self::redirect_with_status(303, location)
  }

  /// Creates a redirect outcome with an explicit 3xx status code.
  ///
  /// Rejects header-unsafe values, protocol-relative targets (`//...`), and unsafe URL schemes
  /// (`javascript:`, `data:`, etc.).
  pub fn redirect_with_status(status: u16, location: impl Into<String>) -> Result<Self, ActionError> {
    let location = location.into();
    if !(300..400).contains(&status) || location.is_empty() || !is_valid_http_field_value(&location) || !is_safe_redirect_location(&location) {
      return Err(ActionError::bad_request("invalid redirect location or status"));
    }
    Ok(Self::Redirect { location, status })
  }

  /// Serializes `value` as JSON into [`ActionOutcome::Data`].
  #[cfg(feature = "json")]
  pub fn json<T: serde::Serialize>(value: &T) -> Result<Self, ActionError> {
    serde_json::to_vec(value).map(Self::Data).map_err(|_| ActionError::internal("failed to serialize action response"))
  }
}

/// Complete response returned by a Server Action, carrying optional streaming metadata and CSP nonce.
pub struct ActionResponse {
  pub outcome: ActionOutcome,
  pub status: Option<u16>,
  pub meta: ResponseMeta,
  pub nonce: Option<String>,
  pub nonce_policy: NoncePolicy,
}

impl ActionResponse {
  pub fn new(outcome: ActionOutcome) -> Self {
    Self { outcome, status: None, meta: ResponseMeta::new(), nonce: None, nonce_policy: NoncePolicy::default() }
  }

  pub fn html(html: impl Into<Html>) -> Self {
    Self::new(ActionOutcome::Html(html.into()))
  }

  pub fn redirect(location: impl Into<String>) -> Result<Self, ActionError> {
    Ok(Self::new(ActionOutcome::redirect(location)?))
  }

  pub fn redirect_with_status(status: u16, location: impl Into<String>) -> Result<Self, ActionError> {
    Ok(Self::new(ActionOutcome::redirect_with_status(status, location)?))
  }

  pub fn data(bytes: Vec<u8>) -> Self {
    Self::new(ActionOutcome::Data(bytes))
  }

  pub fn empty() -> Self {
    Self::new(ActionOutcome::Empty)
  }

  #[cfg(feature = "json")]
  pub fn json<T: serde::Serialize>(value: &T) -> Result<Self, ActionError> {
    Ok(Self::new(ActionOutcome::json(value)?))
  }

  pub fn with_status(mut self, status: u16) -> Self {
    self.status = Some(status);
    self
  }

  pub fn with_meta(mut self, meta: ResponseMeta) -> Self {
    self.meta = meta;
    self
  }

  pub fn with_nonce(mut self, nonce: impl Into<String>) -> Self {
    self.nonce = Some(nonce.into());
    self
  }

  pub fn with_nonce_policy(mut self, policy: NoncePolicy) -> Self {
    self.nonce_policy = policy;
    self
  }
}

impl From<Html> for ActionResponse {
  fn from(html: Html) -> Self {
    Self::html(html)
  }
}

impl From<ActionOutcome> for ActionResponse {
  fn from(outcome: ActionOutcome) -> Self {
    Self::new(outcome)
  }
}

type ActionHandler = Arc<dyn for<'a> Fn(ActionPayload<'a>, usize) -> BoxFuture<'static, Result<ActionResponse, ActionError>> + Send + Sync>;

/// Typed registry of SSR Server Actions dispatched by name.
#[derive(Clone)]
pub struct ActionRegistry {
  handlers: FxHashMap<String, ActionHandler>,
  max_body_bytes: usize,
}

impl Default for ActionRegistry {
  fn default() -> Self {
    Self::new()
  }
}

impl fmt::Debug for ActionRegistry {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ActionRegistry").field("count", &self.handlers.len()).field("max_body_bytes", &self.max_body_bytes).finish()
  }
}

impl ActionRegistry {
  pub fn new() -> Self {
    Self { handlers: FxHashMap::default(), max_body_bytes: DEFAULT_MAX_ACTION_BODY_BYTES }
  }

  pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
    self.max_body_bytes = max_body_bytes;
    self
  }

  #[inline]
  pub fn max_body_bytes(&self) -> usize {
    self.max_body_bytes
  }

  #[inline]
  pub fn contains(&self, name: &str) -> bool {
    self.handlers.contains_key(name)
  }

  #[inline]
  pub fn len(&self) -> usize {
    self.handlers.len()
  }

  #[inline]
  pub fn is_empty(&self) -> bool {
    self.handlers.is_empty()
  }

  fn insert_handler(mut self, name: impl Into<String>, handler: ActionHandler) -> Result<Self, SsrError> {
    let name = name.into();
    if !is_valid_action_name(&name) {
      return Err(SsrError::Codec("invalid server action name".into()));
    }
    self.handlers.insert(name, handler);
    Ok(self)
  }

  fn register_decoded<T, F, Fut, R, D>(self, name: impl Into<String>, decode: D, handler: F) -> Result<Self, SsrError>
  where
    T: Send + 'static,
    F: Fn(T) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<R, ActionError>> + Send + 'static,
    R: Into<ActionResponse>,
    D: Fn(ActionPayload<'_>, usize) -> Result<T, ActionError> + Send + Sync + 'static,
  {
    let handler = Arc::new(handler);
    self.insert_handler(
      name,
      Arc::new(move |payload, max_body_bytes| {
        let input = match decode(payload, max_body_bytes) {
          Ok(v) => v,
          Err(e) => return Box::pin(std::future::ready(Err(e))),
        };
        let h = Arc::clone(&handler);
        Box::pin(async move { h(input).await.map(Into::into) })
      }),
    )
  }

  /// Registers a Server Action that receives URL-encoded [`FormData`].
  pub fn register_form<F, Fut, R>(self, name: impl Into<String>, handler: F) -> Result<Self, SsrError>
  where
    F: Fn(FormData) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<R, ActionError>> + Send + 'static,
    R: Into<ActionResponse>,
  {
    self.register_decoded(
      name,
      |payload, _max_body_bytes| match payload {
        ActionPayload::Form(f) => Ok(f),
        ActionPayload::Bytes(b) => FormData::try_parse(b, DEFAULT_MAX_FORM_FIELDS),
        ActionPayload::Json(_) | ActionPayload::Postcard(_) => Err(ActionError::bad_request("expected application/x-www-form-urlencoded payload")),
      },
      handler,
    )
  }

  /// Registers a typed JSON Server Action.
  #[cfg(feature = "json")]
  pub fn register_json<T, F, Fut, R>(self, name: impl Into<String>, handler: F) -> Result<Self, SsrError>
  where
    T: DeserializeOwned + Send + 'static,
    F: Fn(T) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<R, ActionError>> + Send + 'static,
    R: Into<ActionResponse>,
  {
    self.register_decoded(
      name,
      |payload, _max_body_bytes| match payload {
        ActionPayload::Json(b) | ActionPayload::Bytes(b) => serde_json::from_slice(b).map_err(|_| ActionError::bad_request("invalid JSON action payload")),
        ActionPayload::Form(_) | ActionPayload::Postcard(_) => Err(ActionError::bad_request("expected application/json payload")),
      },
      handler,
    )
  }

  /// Registers a typed Postcard Server Action.
  pub fn register_postcard<T, F, Fut, R>(self, name: impl Into<String>, handler: F) -> Result<Self, SsrError>
  where
    T: DeserializeOwned + Send + 'static,
    F: Fn(T) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<R, ActionError>> + Send + 'static,
    R: Into<ActionResponse>,
  {
    self.register_decoded(
      name,
      |payload, max_body_bytes| match payload {
        ActionPayload::Postcard(b) | ActionPayload::Bytes(b) => decode_postcard(b, max_body_bytes).map_err(|e| match e {
          SsrError::Limit(_) => ActionError::custom(413, "action payload too large").with_code("PAYLOAD_TOO_LARGE"),
          _ => ActionError::bad_request("invalid postcard action payload"),
        }),
        ActionPayload::Form(_) | ActionPayload::Json(_) => Err(ActionError::bad_request("expected application/postcard payload")),
      },
      handler,
    )
  }

  /// Registers a low-level Server Action handler accepting any [`ActionPayload`].
  pub fn register_action<F, Fut, R>(self, name: impl Into<String>, handler: F) -> Result<Self, SsrError>
  where
    F: for<'a> Fn(ActionPayload<'a>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<R, ActionError>> + Send + 'static,
    R: Into<ActionResponse>,
  {
    let handler = Arc::new(handler);
    self.insert_handler(
      name,
      Arc::new(move |payload, _max_body_bytes| {
        let fut = handler(payload);
        Box::pin(async move { fut.await.map(Into::into) })
      }),
    )
  }

  /// Dispatches `payload` to the registered action `name`, enforcing `max_body_bytes`.
  pub async fn dispatch(&self, name: &str, payload: ActionPayload<'_>) -> Result<ActionResponse, ActionError> {
    if !is_valid_action_name(name) {
      return Err(ActionError::not_found("server action not found"));
    }
    let Some(handler) = self.handlers.get(name) else {
      return Err(ActionError::not_found("server action not found"));
    };
    let payload_bytes = match &payload {
      ActionPayload::Form(f) => f.byte_len(),
      ActionPayload::Json(b) | ActionPayload::Postcard(b) | ActionPayload::Bytes(b) => b.len(),
    };
    if payload_bytes > self.max_body_bytes {
      return Err(ActionError::custom(413, "action payload too large").with_code("PAYLOAD_TOO_LARGE"));
    }
    handler(payload, self.max_body_bytes).await
  }
}
