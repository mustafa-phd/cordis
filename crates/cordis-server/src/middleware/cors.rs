use serde::{Deserialize, Serialize};
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginPolicy {
  Any,
  Reflect,
  Exact(String),
  List(Vec<String>),
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CorsConfig {
  pub origin: OriginPolicy,
  pub methods: Vec<String>,
  pub allowed_headers: Option<Vec<String>>,
  pub exposed_headers: Vec<String>,
  pub credentials: bool,
  pub max_age: Option<u32>,
  pub preflight_continue: bool,
  pub options_success_status: u16,
}
impl Default for CorsConfig {
  fn default() -> Self {
    Self {
      origin: OriginPolicy::Any,
      methods: ["GET", "HEAD", "PUT", "PATCH", "POST", "DELETE"].map(Into::into).to_vec(),
      allowed_headers: None,
      exposed_headers: vec![],
      credentials: false,
      max_age: None,
      preflight_continue: false,
      options_success_status: 204,
    }
  }
}
#[cfg(not(target_arch = "wasm32"))]
struct CompiledCors {
  origin: OriginPolicy,
  origin_set: Option<std::collections::HashSet<String>>,
  methods: String,
  allowed_headers: Option<String>,
  exposed_headers: Option<String>,
  credentials: bool,
  max_age: Option<String>,
  preflight_continue: bool,
  options_success_status: u16,
}
#[cfg(not(target_arch = "wasm32"))]
impl CompiledCors {
  fn new(cfg: CorsConfig) -> Self {
    let origin_set = if let OriginPolicy::List(ref l) = cfg.origin { Some(l.iter().cloned().collect()) } else { None };
    Self {
      origin: cfg.origin,
      origin_set,
      methods: cfg.methods.join(", "),
      allowed_headers: cfg.allowed_headers.map(|a| a.join(", ")),
      exposed_headers: (!cfg.exposed_headers.is_empty()).then(|| cfg.exposed_headers.join(", ")),
      credentials: cfg.credentials,
      max_age: cfg.max_age.map(|m| m.to_string()),
      preflight_continue: cfg.preflight_continue,
      options_success_status: cfg.options_success_status,
    }
  }
  fn match_origin<'a>(&self, origin: &'a str) -> Option<&'a str> {
    match &self.origin {
      OriginPolicy::Any => Some("*"),
      OriginPolicy::Exact(e) => (e == origin).then_some(origin),
      OriginPolicy::List(_) => self.origin_set.as_ref().is_some_and(|s| s.contains(origin)).then_some(origin),
      OriginPolicy::Reflect => {
        let ok = !origin.is_empty()
          && !origin.bytes().any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b',' | b'\\' | b'@' | b'?' | b'#'))
          && origin.strip_prefix("https://").or_else(|| origin.strip_prefix("http://")).is_some_and(|a| !a.is_empty() && !a.contains('/'))
          && url::Url::parse(origin).is_ok_and(|u| {
            matches!(u.scheme(), "http" | "https") && u.has_host() && u.username().is_empty() && u.password().is_none() && u.path() == "/" && u.query().is_none() && u.fragment().is_none()
          });
        ok.then_some(origin)
      }
    }
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub fn register(ctx: &cordis_core::Context, cfg: CorsConfig) -> Result<cordis_core::Disposable, crate::ServerError> {
  if cfg.credentials && matches!(cfg.origin, OriginPolicy::Any) {
    return Err(crate::ServerError::internal("CORS credentials cannot be combined with wildcard origin '*'"));
  }
  let cfg = CompiledCors::new(cfg);
  on_request!(ctx, move |p, next| {
    let varies = !matches!(cfg.origin, OriginPolicy::Any);
    let origin = p.req.headers().get_joined("origin");
    let matched = origin.as_deref().and_then(|o| cfg.match_origin(o));
    let is_preflight = matched.is_some() && p.req.method() == "OPTIONS" && p.req.headers().get_first("access-control-request-method").is_some();
    let req_hdrs = (is_preflight && cfg.allowed_headers.is_none()).then(|| p.req.headers().get_joined("access-control-request-headers")).flatten();
    if let Some(ref h) = req_hdrs
      && (!cordis_http::is_valid_http_field_value(h) || !h.is_ascii() || h.contains('\t'))
    {
      if varies {
        p.res.append_header("vary", "Origin");
      }
      return Box::pin(std::future::ready(Ok(Err(crate::HttpError::new(400, Some("Invalid Access-Control-Request-Headers")).into()))));
    }
    let mut short_circuit = false;
    if varies || matched.is_some() {
      p.res.with_data(|d, fin| {
        if varies {
          d.headers.append_sanitized("vary", "Origin");
        }
        let Some(o) = matched else { return };
        d.headers.set_sanitized("access-control-allow-origin", o);
        if cfg.credentials {
          d.headers.set_sanitized("access-control-allow-credentials", "true");
        }
        if let Some(ref exposed) = cfg.exposed_headers {
          d.headers.set_sanitized("access-control-expose-headers", exposed);
        }
        if is_preflight {
          d.headers.set_sanitized("access-control-allow-methods", &cfg.methods);
          match (&cfg.allowed_headers, &req_hdrs) {
            (Some(ah), _) => d.headers.set_sanitized("access-control-allow-headers", ah),
            (None, rh) => {
              d.headers.append_sanitized("vary", "Access-Control-Request-Headers");
              if let Some(h) = rh {
                d.headers.set_sanitized("access-control-allow-headers", h);
              }
            }
          }
          if let Some(ref ma) = cfg.max_age {
            d.headers.set_sanitized("access-control-max-age", ma);
          }
          if !cfg.preflight_continue {
            d.set_status(cfg.options_success_status);
            (d.body, *fin, short_circuit) = (crate::FinalizedBody::Empty, true, true);
          }
        }
      });
    }
    if short_circuit { Box::pin(std::future::ready(Ok(Ok(())))) } else { next() }
  })
  .map_err(Into::into)
}
