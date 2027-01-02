use crate::http::cookie::CookieKeyRing;
use crate::middleware::csrf::{CsrfConfig, validate_origin_and_fetch_site, verify_double_submit};
use crate::server::{HttpMiddleware, async_handler};
use crate::{Request, Res, Response, ServerError};
use cordis_ssr::{ActionError, ActionOutcome, ActionPayload, ActionRegistry, FormData, RenderOptions, SERVER_ACTION_ID_HEADER, is_valid_action_name};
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
  /// Optional base [`RenderOptions`] used when rendering `ActionOutcome::Html`.
  pub render_options: Option<RenderOptions>,
}

impl Default for ServerActionOptions {
  fn default() -> Self {
    Self { csrf: CsrfConfig::default(), csrf_keys: None, check_csrf: true, render_options: None }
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

  pub fn with_trusted_origin(mut self, origin: impl Into<String>) -> Self {
    self.csrf.trusted_origins.push(origin.into());
    self
  }

  pub fn with_render_options(mut self, opts: RenderOptions) -> Self {
    self.render_options = Some(opts);
    self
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

fn push_json_escaped(out: &mut String, s: &str) {
  out.push('"');
  for ch in s.chars() {
    match ch {
      '"' => out.push_str("\\\""),
      '\\' => out.push_str("\\\\"),
      '\n' => out.push_str("\\n"),
      '\r' => out.push_str("\\r"),
      '\t' => out.push_str("\\t"),
      c if (c as u32) < 0x20 => {
        use std::fmt::Write as _;
        let _ = write!(out, "\\u{:04x}", c as u32);
      }
      c => out.push(c),
    }
  }
  out.push('"');
}

fn format_action_error_json(err: &ActionError) -> String {
  let mut out = String::with_capacity(64 + err.message.len());
  out.push_str("{\"ok\":false,\"error\":{");
  if let Some(ref code) = err.code {
    out.push_str("\"code\":");
    push_json_escaped(&mut out, code);
    out.push(',');
  }
  out.push_str("\"message\":");
  push_json_escaped(&mut out, &err.message);
  if !err.fields.is_empty() {
    out.push_str(",\"fields\":[");
    for (i, (k, v)) in err.fields.iter().enumerate() {
      if i > 0 {
        out.push(',');
      }
      out.push_str("{\"field\":");
      push_json_escaped(&mut out, k);
      out.push_str(",\"message\":");
      push_json_escaped(&mut out, v);
      out.push('}');
    }
    out.push(']');
  }
  out.push_str("}}");
  out
}

fn format_redirect_json(location: &str, status: u16) -> String {
  let mut out = String::with_capacity(48 + location.len());
  out.push_str("{\"ok\":true,\"redirect\":");
  push_json_escaped(&mut out, location);
  out.push_str(",\"status\":");
  out.push_str(&status.to_string());
  out.push('}');
  out
}

async fn validate_action_csrf(req: &Request, options: &ServerActionOptions, form_data: Option<&FormData>) -> Res<()> {
  if !options.check_csrf {
    return Ok(());
  }
  if options.csrf.check_fetch_metadata {
    validate_origin_and_fetch_site(req, &options.csrf.trusted_origins)?;
  }
  if options.csrf.require_token {
    let Some(cookie_val) = req.cookie(&options.csrf.cookie_name).map(str::to_owned) else {
      return Err(ServerError::forbidden("missing CSRF token cookie").with_code("CSRF_FORBIDDEN"));
    };
    let submitted = req
      .header(&options.csrf.header_name)
      .map(|v| v.trim().to_owned())
      .filter(|s| !s.is_empty())
      .or_else(|| if options.csrf.form_field.is_empty() { None } else { form_data.and_then(|f| f.get(&options.csrf.form_field)).map(|v| v.trim().to_owned()).filter(|s| !s.is_empty()) });
    let Some(submitted) = submitted else {
      return Err(ServerError::forbidden("missing CSRF token").with_code("CSRF_FORBIDDEN"));
    };
    let active_keys = options.csrf_keys.clone().or_else(|| req.state::<CookieKeyRing>());
    ensure!(verify_double_submit(&cookie_val, &submitted, active_keys.as_deref()), ServerError::forbidden("invalid CSRF token").with_code("CSRF_FORBIDDEN"));
  }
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
      let body = req.bytes().await?;
      if body.len() > registry.max_body_bytes() {
        return Err(ServerError::payload_too_large("Payload Too Large"));
      }
      let is_form = media_type.as_deref() == Some("application/x-www-form-urlencoded");
      let parsed_form = is_form.then(|| FormData::parse(&body));
      validate_action_csrf(&req, &options, parsed_form.as_ref()).await?;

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
              if json_mode {
                res.status(200);
                res.set_header("content-type", "application/json; charset=utf-8");
                res.set_header("x-cordis-action-redirect", location.as_str());
                res.bytes(format_redirect_json(&location, status).into_bytes());
              } else {
                res.status(action_res.status.unwrap_or(status));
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
              res.status(action_res.status.unwrap_or(200));
              res.set_header("content-type", "application/json; charset=utf-8");
              res.bytes(bytes);
            }
            ActionOutcome::Empty => {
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
