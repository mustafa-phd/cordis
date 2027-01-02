//! Built-in Cross-Site Request Forgery (CSRF) protection middleware.
//!
//! Combines Fetch Metadata (`Sec-Fetch-Site` / `Origin`) validation with signed
//! or unsigned double-submit cookie/header/form CSRF tokens verified in constant
//! time, safe-method bypass (`GET`/`HEAD`/`OPTIONS`), and configurable exempt
//! paths and trusted origins.

use crate::http::cookie::{CookieKey, CookieKeyRing, CookieOptions, SameSite};
use crate::{Res, ServerError};
#[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
use cordis_integrity::encode_hex_lower;
use cordis_integrity::{blake3_hash, constant_time_eq_32, decode_hex_array};
use serde::{Deserialize, Serialize};

const CSRF_TOKEN_DOMAIN: &[u8] = b"cordis-server:csrf-token:v1\0";
const CSRF_NONCE_BYTES: usize = 16;

/// Extracted or newly issued CSRF token attached to a request's extensions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsrfToken(pub String);

impl CsrfToken {
  #[inline]
  pub fn as_str(&self) -> &str {
    &self.0
  }
}

impl std::ops::Deref for CsrfToken {
  type Target = str;
  #[inline]
  fn deref(&self) -> &str {
    &self.0
  }
}

impl AsRef<str> for CsrfToken {
  #[inline]
  fn as_ref(&self) -> &str {
    &self.0
  }
}

/// Configuration for the built-in CSRF protection middleware.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CsrfConfig {
  /// Cookie name carrying the CSRF token (default: `"cordis_csrf"`).
  pub cookie_name: String,
  /// Request header name checked for the submitted CSRF token (default: `"x-csrf-token"`).
  pub header_name: String,
  /// URL-encoded form field name checked when the header is absent (default: `"_csrf"`).
  pub form_field: String,
  /// Cookie attributes used when issuing a new CSRF cookie on safe requests.
  pub cookie_options: CookieOptions,
  /// HTTP methods treated as safe and bypassed (default: `["GET", "HEAD", "OPTIONS"]`).
  pub safe_methods: Vec<String>,
  /// Path prefixes exempt from CSRF enforcement (exact match or segment prefix).
  pub exempt_paths: Vec<String>,
  /// Additional cross-site origins explicitly trusted for unsafe requests.
  pub trusted_origins: Vec<String>,
  /// Enforce `Sec-Fetch-Site` and `Origin` same-origin checks (default: `true`).
  pub check_fetch_metadata: bool,
  /// Require double-submit cookie + header/form token match (default: `true`).
  pub require_token: bool,
  /// Automatically issue a CSRF cookie on safe requests when missing/invalid (default: `true`).
  pub issue_cookie_on_safe: bool,
}

impl Default for CsrfConfig {
  fn default() -> Self {
    Self {
      cookie_name: "cordis_csrf".into(),
      header_name: "x-csrf-token".into(),
      form_field: "_csrf".into(),
      cookie_options: CookieOptions::new().with_http_only(false).with_same_site(SameSite::Lax),
      safe_methods: ["GET", "HEAD", "OPTIONS"].map(Into::into).to_vec(),
      exempt_paths: Vec::new(),
      trusted_origins: Vec::new(),
      check_fetch_metadata: true,
      require_token: true,
      issue_cookie_on_safe: true,
    }
  }
}

impl CsrfConfig {
  pub fn new() -> Self {
    Self::default()
  }

  pub fn with_cookie_name(mut self, name: impl Into<String>) -> Self {
    self.cookie_name = name.into();
    self
  }

  pub fn with_header_name(mut self, name: impl Into<String>) -> Self {
    self.header_name = name.into();
    self
  }

  pub fn with_form_field(mut self, field: impl Into<String>) -> Self {
    self.form_field = field.into();
    self
  }

  pub fn with_cookie_options(mut self, opts: CookieOptions) -> Self {
    self.cookie_options = opts;
    self
  }

  pub fn with_safe_methods(mut self, methods: impl IntoIterator<Item = impl Into<String>>) -> Self {
    self.safe_methods = methods.into_iter().map(Into::into).collect();
    self
  }

  pub fn with_exempt_paths(mut self, paths: impl IntoIterator<Item = impl Into<String>>) -> Self {
    self.exempt_paths = paths.into_iter().map(Into::into).collect();
    self
  }

  pub fn with_trusted_origins(mut self, origins: impl IntoIterator<Item = impl Into<String>>) -> Self {
    self.trusted_origins = origins.into_iter().map(Into::into).collect();
    self
  }

  pub fn with_check_fetch_metadata(mut self, enabled: bool) -> Self {
    self.check_fetch_metadata = enabled;
    self
  }

  pub fn with_require_token(mut self, enabled: bool) -> Self {
    self.require_token = enabled;
    self
  }

  pub fn with_issue_cookie_on_safe(mut self, enabled: bool) -> Self {
    self.issue_cookie_on_safe = enabled;
    self
  }
}

/// Constant-time equality comparison for arbitrary byte slices.
#[inline]
pub fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
  let ha = blake3_hash(a);
  let hb = blake3_hash(b);
  a.len() == b.len() && constant_time_eq_32(ha.as_bytes(), hb.as_bytes())
}

#[inline]
fn compute_csrf_mac(key: &CookieKey, nonce_hex: &str) -> [u8; 32] {
  let mut hasher = key.keyed_hasher();
  hasher.update(CSRF_TOKEN_DOMAIN);
  hasher.update(nonce_hex.as_bytes());
  *hasher.finalize().as_bytes()
}

/// Generates a signed CSRF token (`"<32-hex-nonce>.<64-hex-mac>"`) using `ring.primary()`.
#[cfg(not(target_arch = "wasm32"))]
pub fn generate_token(ring: &CookieKeyRing) -> Res<String> {
  let mut nonce = [0u8; CSRF_NONCE_BYTES];
  getrandom::fill(&mut nonce).map_err(|e| ServerError::internal(format!("csrf nonce generation failed: {e}")))?;
  let nonce_hex = encode_hex_lower(&nonce);
  let mac = compute_csrf_mac(ring.primary(), &nonce_hex);
  let mut out = String::with_capacity(nonce_hex.len() + 1 + 64);
  out.push_str(&nonce_hex);
  out.push('.');
  out.push_str(&encode_hex_lower(&mac));
  Ok(out)
}

/// Generates an unsigned random 32-hex-character CSRF token for stateless double-submit mode.
#[cfg(not(target_arch = "wasm32"))]
pub fn generate_unsigned_token() -> Res<String> {
  let mut nonce = [0u8; CSRF_NONCE_BYTES];
  getrandom::fill(&mut nonce).map_err(|e| ServerError::internal(format!("csrf nonce generation failed: {e}")))?;
  Ok(encode_hex_lower(&nonce))
}

/// Verifies a signed CSRF token against `ring` in constant time.
#[inline]
pub fn verify_token(token: &str, ring: &CookieKeyRing) -> bool {
  let Some((nonce_hex, mac_hex)) = token.rsplit_once('.') else { return false };
  if nonce_hex.len() != CSRF_NONCE_BYTES * 2 || !nonce_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
    return false;
  }
  let Ok(tag) = decode_hex_array::<32>(mac_hex) else { return false };
  ring.verify_with(|k| constant_time_eq_32(&compute_csrf_mac(k, nonce_hex), &tag)).is_some()
}

/// Verifies a double-submit CSRF cookie and submitted token in constant time.
///
/// When `ring` is `Some`, also verifies the token's cryptographic MAC against the key ring.
#[inline]
pub fn verify_double_submit(cookie_val: &str, submitted_val: &str, ring: Option<&CookieKeyRing>) -> bool {
  if cookie_val.is_empty() || submitted_val.is_empty() {
    return false;
  }
  if !constant_time_eq_bytes(cookie_val.as_bytes(), submitted_val.as_bytes()) {
    return false;
  }
  ring.is_none_or(|r| verify_token(cookie_val, r))
}

/// Returns `true` when `origin` matches `host` (case-insensitive, stripping default HTTP/HTTPS ports).
pub fn origin_matches_host(origin: &str, host: &str) -> bool {
  let origin = origin.trim();
  let host = host.trim();
  if host.is_empty() || host.bytes().any(|b| b <= 0x20 || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\')) {
    return false;
  }
  let (default_port, auth) = if origin.as_bytes().get(..8).is_some_and(|p| p.eq_ignore_ascii_case(b"https://")) {
    (":443", &origin[8..])
  } else if origin.as_bytes().get(..7).is_some_and(|p| p.eq_ignore_ascii_case(b"http://")) {
    (":80", &origin[7..])
  } else {
    return false;
  };
  if auth.is_empty() || auth.bytes().any(|b| b <= 0x20 || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\')) {
    return false;
  }
  auth.strip_suffix(default_port).unwrap_or(auth).eq_ignore_ascii_case(host.strip_suffix(default_port).unwrap_or(host))
}

fn is_trusted_origin(origin: &str, trusted_origins: &[String]) -> bool {
  let trimmed = origin.trim().trim_end_matches('/');
  trusted_origins.iter().any(|allowed| allowed.trim().trim_end_matches('/').eq_ignore_ascii_case(trimmed))
}

/// Validates `Sec-Fetch-Site` and `Origin` headers on `req` against `Host` and `trusted_origins`.
pub fn validate_origin_and_fetch_site(req: &crate::Request, trusted_origins: &[String]) -> Res<()> {
  let origin = req.header("origin");
  if let Some(sfs) = req.header("sec-fetch-site") {
    let sfs = sfs.trim();
    if !sfs.eq_ignore_ascii_case("same-origin") && !sfs.eq_ignore_ascii_case("none") {
      let allowed = origin.as_deref().is_some_and(|o| is_trusted_origin(o, trusted_origins));
      ensure!(allowed, ServerError::forbidden("CSRF origin check failed").with_code("CSRF_FORBIDDEN"));
    }
  }
  if let Some(origin) = origin {
    if is_trusted_origin(&origin, trusted_origins) {
      return Ok(());
    }
    let Some(host) = req.header("host") else {
      return Err(ServerError::forbidden("CSRF origin check failed").with_code("CSRF_FORBIDDEN"));
    };
    ensure!(origin_matches_host(&origin, &host), ServerError::forbidden("CSRF origin check failed").with_code("CSRF_FORBIDDEN"));
  }
  Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
  use super::{CsrfConfig, CsrfToken, generate_token, generate_unsigned_token, validate_origin_and_fetch_site, verify_double_submit, verify_token};
  use crate::http::cookie::{CookieKeyRing, format_set_cookie};
  use crate::middleware::{get_server, path_matches_prefix, resolve_scope_prefix};
  use crate::{HttpMiddleware, Request, Res, ServerError, ServerHookHandle};
  use cordis_core::Context;
  use std::sync::Arc;

  struct CompiledCsrf {
    config: CsrfConfig,
    keys: Option<Arc<CookieKeyRing>>,
    scope_prefix: Option<String>,
  }

  impl CompiledCsrf {
    #[inline]
    fn is_safe_method(&self, method: &str) -> bool {
      self.config.safe_methods.iter().any(|m| m.eq_ignore_ascii_case(method))
    }

    #[inline]
    fn is_exempt_path(&self, path: &str) -> bool {
      self.config.exempt_paths.iter().any(|p| {
        let norm = p.trim_end_matches('/');
        if norm.is_empty() { path == "/" } else { path_matches_prefix(path, norm) }
      })
    }

    async fn extract_submitted_token(&self, req: &Request) -> Res<Option<String>> {
      if let Some(hdr) = req.header(&self.config.header_name) {
        let trimmed = hdr.trim();
        if !trimmed.is_empty() {
          return Ok(Some(trimmed.to_owned()));
        }
      }
      if self.config.form_field.is_empty() {
        return Ok(None);
      }
      let is_form = req.header("content-type").is_some_and(|ct| ct.split(';').next().is_some_and(|m| m.trim().eq_ignore_ascii_case("application/x-www-form-urlencoded")));
      if !is_form {
        return Ok(None);
      }
      let body = req.peek_body_bytes().await?;
      for (k, v) in url::form_urlencoded::parse(&body) {
        if k == self.config.form_field {
          let trimmed = v.trim();
          if !trimmed.is_empty() {
            return Ok(Some(trimmed.to_owned()));
          }
        }
      }
      Ok(None)
    }
  }

  fn build_csrf_middleware(compiled: Arc<CompiledCsrf>) -> HttpMiddleware {
    Arc::new(move |req, res, next| {
      let compiled = Arc::clone(&compiled);
      Box::pin(async move {
        let path = req.path();
        if let Some(ref pfx) = compiled.scope_prefix
          && !path_matches_prefix(path, pfx)
        {
          return next.run().await;
        }
        let active_keys = compiled.keys.clone().or_else(|| req.state::<CookieKeyRing>());
        let ring = active_keys.as_deref();

        if compiled.is_safe_method(req.method()) {
          if compiled.config.issue_cookie_on_safe {
            let existing = req.cookie(&compiled.config.cookie_name).map(str::to_owned);
            let valid_existing = existing.filter(|tok| !tok.is_empty() && ring.is_none_or(|r| verify_token(tok, r)));
            let token = match valid_existing {
              Some(tok) => tok,
              None => {
                let tok = match ring {
                  Some(r) => generate_token(r)?,
                  None => generate_unsigned_token()?,
                };
                let set_cookie = format_set_cookie(&compiled.config.cookie_name, &tok, &compiled.config.cookie_options)?;
                res.append_header("set-cookie", set_cookie);
                tok
              }
            };
            req.insert_ext(CsrfToken(token));
          }
          return next.run().await;
        }

        if compiled.is_exempt_path(path) {
          return next.run().await;
        }

        if compiled.config.check_fetch_metadata {
          validate_origin_and_fetch_site(&req, &compiled.config.trusted_origins)?;
        }

        if compiled.config.require_token {
          let Some(cookie_val) = req.cookie(&compiled.config.cookie_name).map(str::to_owned) else {
            return Err(ServerError::forbidden("missing CSRF token cookie").with_code("CSRF_FORBIDDEN"));
          };
          let Some(submitted) = compiled.extract_submitted_token(&req).await? else {
            return Err(ServerError::forbidden("missing CSRF token").with_code("CSRF_FORBIDDEN"));
          };
          ensure!(verify_double_submit(&cookie_val, &submitted, ring), ServerError::forbidden("invalid CSRF token").with_code("CSRF_FORBIDDEN"));
          req.insert_ext(CsrfToken(cookie_val));
        }

        next.run().await
      })
    })
  }

  /// Creates a standalone CSRF protection [`HttpMiddleware`].
  ///
  /// When `keys` is `Some`, tokens are cryptographically signed with BLAKE3 keyed MACs.
  /// When `keys` is `None`, checks app state for [`CookieKeyRing`], falling back to
  /// unsigned double-submit validation if none is installed.
  pub fn middleware(config: CsrfConfig, keys: Option<Arc<CookieKeyRing>>) -> HttpMiddleware {
    build_csrf_middleware(Arc::new(CompiledCsrf { config, keys, scope_prefix: None }))
  }

  /// Registers CSRF protection middleware on the `std:server` service in `ctx`.
  pub fn register(ctx: &Context, config: CsrfConfig) -> Res<Arc<ServerHookHandle>> {
    register_inner(ctx, config, None)
  }

  /// Registers CSRF protection middleware on `std:server` with an explicit [`CookieKeyRing`].
  pub fn register_with_keys(ctx: &Context, config: CsrfConfig, keys: Arc<CookieKeyRing>) -> Res<Arc<ServerHookHandle>> {
    register_inner(ctx, config, Some(keys))
  }

  fn register_inner(ctx: &Context, config: CsrfConfig, keys: Option<Arc<CookieKeyRing>>) -> Res<Arc<ServerHookHandle>> {
    let srv = get_server(ctx)?;
    let scope_prefix = resolve_scope_prefix(ctx, None);
    let mw = build_csrf_middleware(Arc::new(CompiledCsrf { config, keys, scope_prefix }));
    srv.middleware(ctx, mw)
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::{middleware, register, register_with_keys};
