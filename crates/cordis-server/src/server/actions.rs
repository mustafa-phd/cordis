use crate::http::cookie::CookieKeyRing;
use crate::middleware::csrf::{CsrfConfig, validate_origin_and_fetch_site_with, verify_double_submit};
use crate::server::{HttpMiddleware, async_handler};
use crate::{Request, Res, Response, ServerError};
use cordis_ssr::{ActionError, ActionOutcome, ActionPayload, ActionRegistry, DEFAULT_MAX_FORM_FIELDS, FormData, RenderOptions, SERVER_ACTION_ID_HEADER, SsrHeaderSink, is_valid_action_name};
use serde::Serialize;
use std::sync::Arc;

/// Configuration options for [`server_action_handler_with_options`].
#[derive(Debug, Clone)]
pub struct ServerActionOptions {
  /// CSRF validation policy applied to every Server Action request when `check_csrf` is `true`.
  pub csrf: CsrfConfig,
  /// Optional key ring for signed CSRF double-submit tokens. Falls back to `req.state::<CookieKeyRing>()`.
  pub csrf_keys: Option<Arc<CookieKeyRing>>,
  /// Whether to enforce CSRF (Origin/Sec-Fetch-Site + double-submit token) on Server Action requests.
  /// Defaults to `true`.
  pub check_csrf: bool,
  /// Whether to allow `text/plain` request bodies (defaults to `false` to block CORS-simple CSRF).
  pub allow_text_plain: bool,
  /// Optional base [`RenderOptions`] used when rendering `ActionOutcome::Html`.
  pub render_options: Option<RenderOptions>,
}

impl Default for ServerActionOptions {
  fn default() -> Self {
    Self { csrf: CsrfConfig::default(), csrf_keys: None, check_csrf: true, allow_text_plain: false, render_options: None }
  }
}

impl ServerActionOptions {
  pub fn new() -> Self {
    Self::default()
  }

  pub fn with_csrf(mut self, csrf: CsrfConfig) -> Self {
    self.csrf = csrf;
    self
  }

  pub fn with_csrf_keys(mut self, keys: Arc<CookieKeyRing>) -> Self {
    self.csrf_keys = Some(keys);
    self
  }

  pub fn with_csrf_disabled(mut self) -> Self {
    self.check_csrf = false;
    self
  }

  pub fn with_allow_text_plain(mut self, allow: bool) -> Self {
    self.allow_text_plain = allow;
    self
  }

  pub fn with_trusted_origin(mut self, origin: impl Into<String>) -> Self {
    self.csrf.trusted_origins.push(origin.into());
    self
  }

  pub fn with_render_options(mut self, opts: RenderOptions) -> Self {
    self.render_options = Some(opts);
    self
  }
}

struct ResponseMetaSink<'a>(&'a Response);

impl SsrHeaderSink for ResponseMetaSink<'_> {
  fn set_status(&mut self, status: u16) {
    self.0.status(status);
  }
  fn has_header(&self, name: &str) -> bool {
    self.0.has_header(name)
  }
  fn set_header(&mut self, name: &str, value: &str) {
    self.0.set_header(name, value);
  }
  fn append_header(&mut self, name: &str, value: &str) {
    self.0.append_header(name, value);
  }
}

fn wants_json_response(req: &Request) -> bool {
  if req.header(SERVER_ACTION_ID_HEADER).is_some() {
    return true;
  }
  if let Some(accept) = req.header("accept") {
    let lower = accept.to_ascii_lowercase();
    let json_pos = lower.find("application/json");
    let html_pos = lower.find("text/html");
    return match (json_pos, html_pos) {
      (Some(j), Some(h)) => j < h,
      (Some(_), None) => true,
      _ => false,
    };
  }
  false
}

#[derive(Serialize)]
struct ActionErrorField<'a> {
  field: &'a str,
  message: &'a str,
}

#[derive(Serialize)]
struct ActionErrorBody<'a> {
  #[serde(skip_serializing_if = "Option::is_none")]
  code: Option<&'a str>,
  message: &'a str,
  #[serde(skip_serializing_if = "Vec::is_empty")]
  fields: Vec<ActionErrorField<'a>>,
}

#[derive(Serialize)]
struct ActionErrorEnvelope<'a> {
  ok: bool,
  error: ActionErrorBody<'a>,
}

#[derive(Serialize)]
struct ActionRedirectEnvelope<'a> {
  ok: bool,
  redirect: &'a str,
  status: u16,
}

fn format_action_error_json(err: &ActionError) -> String {
  let envelope = ActionErrorEnvelope {
    ok: false,
    error: ActionErrorBody { code: err.code.as_deref(), message: &err.message, fields: err.fields.iter().map(|(k, v)| ActionErrorField { field: k, message: v }).collect() },
  };
  serde_json::to_string(&envelope).unwrap_or_else(|_| "{\"ok\":false,\"error\":{\"message\":\"Internal Server Error\"}}".into())
}

fn format_redirect_json(location: &str, status: u16) -> String {
  let envelope = ActionRedirectEnvelope { ok: true, redirect: location, status };
  serde_json::to_string(&envelope).unwrap_or_else(|_| "{\"ok\":true,\"redirect\":\"/\",\"status\":303}".into())
}

/// Validates CSRF checks that do not require buffering the request body.
/// Returns `Ok(Some(cookie_val))` when a form-encoded body fallback token check is still needed.
fn validate_action_csrf_pre_body(req: &Request, options: &ServerActionOptions, is_form: bool) -> Res<Option<String>> {
  if !options.check_csrf {
    return Ok(None);
  }
  if options.csrf.check_fetch_metadata {
    validate_origin_and_fetch_site_with(req, &options.csrf.trusted_origins, false, !options.csrf.require_token)?;
  }
  if options.csrf.require_token {
    let Some(cookie_val) = req.cookie(&options.csrf.cookie_name) else {
      return Err(ServerError::forbidden("missing CSRF token cookie").with_code("CSRF_FORBIDDEN"));
    };
    if let Some(hdr) = req.header(&options.csrf.header_name) {
      let submitted = hdr.trim();
      if !submitted.is_empty() {
        let active_keys = options.csrf_keys.clone().or_else(|| req.state::<CookieKeyRing>());
        ensure!(verify_double_submit(cookie_val, submitted, active_keys.as_deref()), ServerError::forbidden("invalid CSRF token").with_code("CSRF_FORBIDDEN"));
        return Ok(None);
      }
    }
    if is_form && !options.csrf.form_field.is_empty() {
      return Ok(Some(cookie_val.to_owned()));
    }
    return Err(ServerError::forbidden("missing CSRF token").with_code("CSRF_FORBIDDEN"));
  }
  Ok(None)
}

fn validate_action_csrf_form_token(req: &Request, options: &ServerActionOptions, cookie_val: &str, form_data: &FormData) -> Res<()> {
  let submitted = form_data.get(&options.csrf.form_field).map(str::trim).filter(|s| !s.is_empty());
  let Some(submitted) = submitted else {
    return Err(ServerError::forbidden("missing CSRF token").with_code("CSRF_FORBIDDEN"));
  };
  let active_keys = options.csrf_keys.clone().or_else(|| req.state::<CookieKeyRing>());
  ensure!(verify_double_submit(cookie_val, submitted, active_keys.as_deref()), ServerError::forbidden("invalid CSRF token").with_code("CSRF_FORBIDDEN"));
  Ok(())
}

fn write_action_error(res: &Response, err: &ActionError, json_mode: bool) {
  res.status(err.status);
  if !res.has_header("cache-control") {
    res.set_header("cache-control", "private, no-store");
  }
  if json_mode {
    res.set_header("content-type", "application/json; charset=utf-8");
    res.bytes(format_action_error_json(err).into_bytes());
  } else {
    res.set_header("content-type", "text/plain; charset=utf-8");
    res.bytes(err.message.as_bytes().to_vec());
  }
}

/// Builds an [`HttpMiddleware`] that dispatches SSR Server Action `POST` requests to `registry`
/// with default [`ServerActionOptions`] (CSRF protection enabled).
pub fn server_action_handler(registry: ActionRegistry) -> HttpMiddleware {
  server_action_handler_with_options(registry, ServerActionOptions::default())
}

/// Builds an [`HttpMiddleware`] that dispatches SSR Server Action `POST` requests to `registry`
/// with explicit [`ServerActionOptions`].
pub fn server_action_handler_with_options(registry: ActionRegistry, options: ServerActionOptions) -> HttpMiddleware {
  let registry = Arc::new(registry);
  let options = Arc::new(options);
  async_handler(move |req, res| {
    let registry = Arc::clone(&registry);
    let options = Arc::clone(&options);
    async move {
      if req.method() != "POST" {
        return Err(ServerError::method_not_allowed("Method Not Allowed").with_header("allow", "POST"));
      }
      let name = req.param("name").unwrap_or_default();
      if !is_valid_action_name(name) || !registry.contains(name) {
        return Err(ServerError::not_found("Not Found"));
      }
      let json_mode = wants_json_response(&req);
      let media_type = req.header("content-type").and_then(|ct| ct.split(';').next().map(|m| m.trim().to_ascii_lowercase()));
      if !options.allow_text_plain && media_type.as_deref() == Some("text/plain") {
        return Err(ServerError::unsupported_media_type("Unsupported Media Type").with_code("UNSUPPORTED_MEDIA_TYPE"));
      }
      let max_body_bytes = registry.max_body_bytes();
      if let Some(cl) = req.header("content-length").and_then(|v| v.trim().parse::<usize>().ok())
        && cl > max_body_bytes
      {
        return Err(ServerError::payload_too_large("Payload Too Large").with_code("PAYLOAD_TOO_LARGE"));
      }
      let is_form = media_type.as_deref() == Some("application/x-www-form-urlencoded");
      let deferred_form_cookie = validate_action_csrf_pre_body(&req, &options, is_form)?;

      let body = req.bytes().await?;
      if body.len() > max_body_bytes {
        return Err(ServerError::payload_too_large("Payload Too Large").with_code("PAYLOAD_TOO_LARGE"));
      }
      let parsed_form = if is_form {
        match FormData::try_parse(&body, DEFAULT_MAX_FORM_FIELDS) {
          Ok(f) => Some(f),
          Err(err) => {
            write_action_error(&res, &err, json_mode);
            return Ok(());
          }
        }
      } else {
        None
      };
      if let (Some(cookie_val), Some(form_data)) = (deferred_form_cookie.as_deref(), parsed_form.as_ref()) {
        validate_action_csrf_form_token(&req, &options, cookie_val, form_data)?;
      }

      let payload = match media_type.as_deref() {
        Some("application/x-www-form-urlencoded") => ActionPayload::Form(parsed_form.unwrap_or_default()),
        Some("application/json") => ActionPayload::Json(&body),
        Some("application/postcard") | Some("application/octet-stream") => ActionPayload::Postcard(&body),
        _ => ActionPayload::Bytes(&body),
      };

      match registry.dispatch(name, payload).await {
        Ok(action_res) => {
          if !res.has_header("cache-control") {
            res.set_header("cache-control", "private, no-store");
          }
          match action_res.outcome {
            ActionOutcome::Redirect { location, status } => {
              action_res.meta.apply_to(&mut ResponseMetaSink(&res));
              let effective_status = action_res.status.unwrap_or(status);
              if json_mode {
                res.status(200);
                res.set_header("content-type", "application/json; charset=utf-8");
                res.set_header("x-cordis-action-redirect", location.as_str());
                res.bytes(format_redirect_json(&location, effective_status).into_bytes());
              } else {
                res.status(effective_status);
                res.set_header("location", location);
                res.bytes(Vec::new());
              }
            }
            ActionOutcome::Html(html) => {
              let mut opts = options.render_options.clone().unwrap_or_default().with_nonce_policy(action_res.nonce_policy).with_response_meta(action_res.meta);
              if let Some(nonce) = action_res.nonce {
                opts = opts.with_nonce(nonce);
              }
              if let Some(status) = action_res.status {
                res.status(status);
              }
              res.set_html_stream_with_options(html, opts);
            }
            ActionOutcome::Data(bytes) => {
              action_res.meta.apply_to(&mut ResponseMetaSink(&res));
              res.status(action_res.status.unwrap_or(200));
              if !res.has_header("content-type") {
                res.set_header("content-type", "application/json; charset=utf-8");
              }
              res.bytes(bytes);
            }
            ActionOutcome::Empty => {
              action_res.meta.apply_to(&mut ResponseMetaSink(&res));
              if json_mode {
                res.status(action_res.status.unwrap_or(200));
                res.set_header("content-type", "application/json; charset=utf-8");
                res.bytes(b"{\"ok\":true}".to_vec());
              } else {
                res.status(action_res.status.unwrap_or(204));
                res.bytes(Vec::new());
              }
            }
          }
          Ok(())
        }
        Err(err) => {
          write_action_error(&res, &err, json_mode || media_type.as_deref() == Some("application/json"));
          Ok(())
        }
      }
    }
  })
}
