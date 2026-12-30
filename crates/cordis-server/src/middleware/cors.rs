use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginPolicy {
  #[serde(alias = "Any")]
  Any,
  #[serde(alias = "Reflect")]
  Reflect,
  #[serde(alias = "Exact")]
  Exact(String),
  #[serde(alias = "List")]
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
mod native {
  use super::{CorsConfig, OriginPolicy};
  use ntex::http::header::*;
  type OriginPredicate = Box<dyn Fn(&str, &crate::Request) -> bool + Send + Sync>;
  enum CompiledOrigin {
    Any,
    Reflect,
    Exact(Box<str>, Option<HeaderValue>),
    MapList(std::collections::HashMap<Box<str>, HeaderValue, cordis_core::FastBuildHasher>),
    Predicate(OriginPredicate),
  }
  #[inline]
  fn is_simple_ascii_origin_authority(auth: &str) -> bool {
    let host = match auth.split_once(':') {
      Some((h, port)) => {
        if port.is_empty() || cordis_http::parse_port_bytes(port.as_bytes()).is_none() {
          return false;
        }
        h
      }
      None => auth,
    };
    if host.is_empty() || host.len() > 253 {
      return false;
    }
    let mut last_label = "";
    for label in host.split('.') {
      let lb = label.as_bytes();
      if lb.is_empty()
        || lb.len() > 63
        || !lb[0].is_ascii_alphanumeric()
        || !lb[lb.len() - 1].is_ascii_alphanumeric()
        || !lb.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        || (lb.len() >= 4 && lb[..4].eq_ignore_ascii_case(b"xn--"))
      {
        return false;
      }
      last_label = label;
    }
    last_label.bytes().any(|b| b.is_ascii_alphabetic())
  }
  fn validate_origin_hv(origin: &str) -> Option<HeaderValue> {
    let auth = origin.strip_prefix("https://").or_else(|| origin.strip_prefix("http://"))?;
    if auth.is_empty() || auth.contains('/') || origin.bytes().any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b',' | b'\\' | b'@' | b'?' | b'#')) {
      return None;
    }
    let ok = is_simple_ascii_origin_authority(auth)
      || url::Url::parse(origin)
        .is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.has_host() && u.username().is_empty() && u.password().is_none() && u.path() == "/" && u.query().is_none() && u.fragment().is_none());
    ok.then(|| HeaderValue::from_bytes(origin.as_bytes()).ok()).flatten()
  }
  struct CompiledCors {
    origin: CompiledOrigin,
    varies: bool,
    methods_val: Option<HeaderValue>,
    allowed_headers_val: Option<HeaderValue>,
    has_allowed_headers: bool,
    exposed_headers_val: Option<HeaderValue>,
    credentials: bool,
    max_age_val: Option<HeaderValue>,
    preflight_continue: bool,
    options_success_status: u16,
  }
  impl CompiledCors {
    fn new(cfg: CorsConfig, predicate: Option<OriginPredicate>) -> Self {
      let to_hv = crate::http::sanitized_header_value;
      let varies = predicate.is_some() || !matches!(cfg.origin, OriginPolicy::Any);
      let pairs = |l: Vec<String>| l.into_iter().filter_map(|o| to_hv(&o).map(|hv| (o.into_boxed_str(), hv)));
      let origin = match predicate {
        Some(pred) => CompiledOrigin::Predicate(pred),
        None => match cfg.origin {
          OriginPolicy::Any => CompiledOrigin::Any,
          OriginPolicy::Reflect => CompiledOrigin::Reflect,
          OriginPolicy::Exact(e) => CompiledOrigin::Exact(e.clone().into_boxed_str(), to_hv(&e)),
          OriginPolicy::List(l) => CompiledOrigin::MapList(pairs(l).collect()),
        },
      };
      Self {
        origin,
        varies,
        methods_val: to_hv(&cfg.methods.join(", ")),
        has_allowed_headers: cfg.allowed_headers.is_some(),
        allowed_headers_val: cfg.allowed_headers.as_ref().and_then(|a| to_hv(&a.join(", "))),
        exposed_headers_val: (!cfg.exposed_headers.is_empty()).then(|| cfg.exposed_headers.join(", ")).and_then(|s| to_hv(&s)),
        credentials: cfg.credentials,
        max_age_val: cfg.max_age.and_then(|m| to_hv(&m.to_string())),
        preflight_continue: cfg.preflight_continue,
        options_success_status: cfg.options_success_status,
      }
    }
    fn match_origin_hv(&self, origin: &str, req: &crate::Request) -> Option<HeaderValue> {
      match &self.origin {
        CompiledOrigin::Any => Some(HeaderValue::from_static("*")),
        CompiledOrigin::Exact(e, hv) => (e.as_ref() == origin).then(|| hv.clone()).flatten(),
        CompiledOrigin::MapList(m) => m.get(origin).cloned(),
        CompiledOrigin::Reflect => validate_origin_hv(origin),
        CompiledOrigin::Predicate(pred) => {
          let hv = validate_origin_hv(origin)?;
          pred(origin, req).then_some(hv)
        }
      }
    }
  }
  fn register_compiled(ctx: &cordis_core::Context, cfg: CompiledCors) -> Result<cordis_core::Disposable, crate::ServerError> {
    const HV_VARY_ORIGIN: HeaderValue = HeaderValue::from_static("Origin");
    on_request!(ctx, move |p, next| {
      let origin = p.req.headers().get_ntex_joined(&ORIGIN);
      let matched = origin.as_deref().and_then(|o| cfg.match_origin_hv(o, &p.req));
      let is_preflight = p.req.method().as_bytes() == b"OPTIONS" && matched.is_some() && p.req.headers().get_ntex_first(&ACCESS_CONTROL_REQUEST_METHOD).is_some();
      let req_hdrs = (is_preflight && !cfg.has_allowed_headers).then(|| p.req.headers().get_ntex_joined(&ACCESS_CONTROL_REQUEST_HEADERS)).flatten();
      if req_hdrs.as_deref().is_some_and(|h| !cordis_http::is_valid_http_field_value(h) || !h.is_ascii() || h.contains('\t')) {
        cfg.varies.then(|| p.res.with_headers(|hdrs| hdrs.append_ntex_header(VARY, HV_VARY_ORIGIN)));
        return Box::pin(std::future::ready(Ok(Err(crate::HttpError::new(400, Some("Invalid Access-Control-Request-Headers")).into()))));
      }
      let short_circuit = is_preflight && !cfg.preflight_continue;
      if cfg.varies || matched.is_some() {
        let apply = |h: &mut crate::Headers| {
          cfg.varies.then(|| h.append_ntex_header(VARY, HV_VARY_ORIGIN));
          let Some(o) = matched else { return };
          h.set_ntex_header(ACCESS_CONTROL_ALLOW_ORIGIN, o);
          cfg.credentials.then(|| h.set_ntex_header(ACCESS_CONTROL_ALLOW_CREDENTIALS, HeaderValue::from_static("true")));
          cfg.exposed_headers_val.iter().for_each(|e| h.set_ntex_header(ACCESS_CONTROL_EXPOSE_HEADERS, e.clone()));
          if is_preflight {
            [(ACCESS_CONTROL_ALLOW_METHODS, &cfg.methods_val), (ACCESS_CONTROL_ALLOW_HEADERS, &cfg.allowed_headers_val), (ACCESS_CONTROL_MAX_AGE, &cfg.max_age_val)]
              .into_iter()
              .filter_map(|(n, v)| v.as_ref().map(|v| (n, v.clone())))
              .for_each(|(n, v)| h.set_ntex_header(n, v));
            if !cfg.has_allowed_headers {
              h.append_ntex_header(VARY, HeaderValue::from_static("Access-Control-Request-Headers"));
              req_hdrs.as_deref().and_then(|v| HeaderValue::from_bytes(v.as_bytes()).ok()).into_iter().for_each(|hv| h.set_ntex_header(ACCESS_CONTROL_ALLOW_HEADERS, hv));
            }
          }
        };
        let _ = if short_circuit {
          p.res.finish_with(
            |d| {
              d.set_status(cfg.options_success_status);
              apply(&mut d.headers);
            },
            crate::FinalizedBody::Empty,
          )
        } else {
          p.res.with_headers(apply)
        };
      }
      if short_circuit { Box::pin(std::future::ready(Ok(Ok(())))) } else { next() }
    })
    .map_err(Into::into)
  }
  pub fn register(ctx: &cordis_core::Context, cfg: CorsConfig) -> Result<cordis_core::Disposable, crate::ServerError> {
    ensure!(!(cfg.credentials && matches!(cfg.origin, OriginPolicy::Any)), crate::ServerError::internal("CORS credentials cannot be combined with wildcard origin '*'"));
    register_compiled(ctx, CompiledCors::new(cfg, None))
  }
  pub fn register_with_origin<F: Fn(&str, &crate::Request) -> bool + Send + Sync + 'static>(
    ctx: &cordis_core::Context, cfg: CorsConfig, predicate: F,
  ) -> Result<cordis_core::Disposable, crate::ServerError> {
    register_compiled(ctx, CompiledCors::new(cfg, Some(Box::new(predicate))))
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub use native::{register, register_with_origin};
