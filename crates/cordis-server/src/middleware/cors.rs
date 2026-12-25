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
  origin_set: Option<crate::fxhash::FxHashMap<String, ntex::http::header::HeaderValue>>,
  exact_origin_val: Option<ntex::http::header::HeaderValue>,
  methods_val: Option<ntex::http::header::HeaderValue>,
  allowed_headers_val: Option<ntex::http::header::HeaderValue>,
  has_allowed_headers: bool,
  exposed_headers_val: Option<ntex::http::header::HeaderValue>,
  credentials: bool,
  max_age_val: Option<ntex::http::header::HeaderValue>,
  preflight_continue: bool,
  options_success_status: u16,
}
#[cfg(not(target_arch = "wasm32"))]
impl CompiledCors {
  fn to_hv(s: &str) -> Option<ntex::http::header::HeaderValue> {
    ntex::http::header::HeaderValue::from_bytes(cordis_http::sanitize_header_value(s).as_bytes()).ok()
  }
  fn new(cfg: CorsConfig) -> Self {
    let origin_set = if let OriginPolicy::List(ref l) = cfg.origin {
      let mut m = crate::fxhash::FxHashMap::with_capacity_and_hasher(l.len(), Default::default());
      for o in l {
        if let Some(hv) = Self::to_hv(o) {
          m.insert(o.clone(), hv);
        }
      }
      Some(m)
    } else {
      None
    };
    let exact_origin_val = if let OriginPolicy::Exact(ref e) = cfg.origin { Self::to_hv(e) } else { None };
    let methods_str = cfg.methods.join(", ");
    let has_allowed_headers = cfg.allowed_headers.is_some();
    let allowed_headers_val = cfg.allowed_headers.as_ref().and_then(|a| Self::to_hv(&a.join(", ")));
    let exposed_headers_val = (!cfg.exposed_headers.is_empty()).then(|| cfg.exposed_headers.join(", ")).and_then(|s| Self::to_hv(&s));
    let max_age_val = cfg.max_age.and_then(|m| Self::to_hv(&m.to_string()));
    Self {
      origin: cfg.origin,
      origin_set,
      exact_origin_val,
      methods_val: Self::to_hv(&methods_str),
      allowed_headers_val,
      has_allowed_headers,
      exposed_headers_val,
      credentials: cfg.credentials,
      max_age_val,
      preflight_continue: cfg.preflight_continue,
      options_success_status: cfg.options_success_status,
    }
  }
  fn match_origin_hv(&self, origin: &str) -> Option<ntex::http::header::HeaderValue> {
    match &self.origin {
      OriginPolicy::Any => Some(ntex::http::header::HeaderValue::from_static("*")),
      OriginPolicy::Exact(e) => (e == origin).then(|| self.exact_origin_val.clone()).flatten(),
      OriginPolicy::List(_) => self.origin_set.as_ref().and_then(|s| s.get(origin).cloned()),
      OriginPolicy::Reflect => {
        let ok = !origin.is_empty()
          && !origin.bytes().any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b',' | b'\\' | b'@' | b'?' | b'#'))
          && origin.strip_prefix("https://").or_else(|| origin.strip_prefix("http://")).is_some_and(|a| !a.is_empty() && !a.contains('/'))
          && url::Url::parse(origin).is_ok_and(|u| {
            matches!(u.scheme(), "http" | "https") && u.has_host() && u.username().is_empty() && u.password().is_none() && u.path() == "/" && u.query().is_none() && u.fragment().is_none()
          });
        ok.then(|| ntex::http::header::HeaderValue::from_bytes(origin.as_bytes()).ok()).flatten()
      }
    }
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub fn register(ctx: &cordis_core::Context, cfg: CorsConfig) -> Result<cordis_core::Disposable, crate::ServerError> {
  use ntex::http::header::{
    ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS, ACCESS_CONTROL_MAX_AGE,
    ACCESS_CONTROL_REQUEST_HEADERS, ACCESS_CONTROL_REQUEST_METHOD, HeaderValue, ORIGIN, VARY,
  };
  const HV_TRUE: HeaderValue = HeaderValue::from_static("true");
  const HV_VARY_ORIGIN: HeaderValue = HeaderValue::from_static("Origin");
  const HV_VARY_ACRH: HeaderValue = HeaderValue::from_static("Access-Control-Request-Headers");
  if cfg.credentials && matches!(cfg.origin, OriginPolicy::Any) {
    return Err(crate::ServerError::internal("CORS credentials cannot be combined with wildcard origin '*'"));
  }
  let cfg = CompiledCors::new(cfg);
  on_request!(ctx, move |p, next| {
    let varies = !matches!(cfg.origin, OriginPolicy::Any);
    let origin = p.req.headers().get_ntex_joined(&ORIGIN);
    let matched = origin.as_deref().and_then(|o| cfg.match_origin_hv(o));
    let is_preflight = matched.is_some() && p.req.method() == "OPTIONS" && p.req.headers().get_ntex_first(&ACCESS_CONTROL_REQUEST_METHOD).is_some();
    let req_hdrs = (is_preflight && !cfg.has_allowed_headers).then(|| p.req.headers().get_ntex_joined(&ACCESS_CONTROL_REQUEST_HEADERS)).flatten();
    if let Some(ref h) = req_hdrs
      && (!cordis_http::is_valid_http_field_value(h) || !h.is_ascii() || h.contains('\t'))
    {
      if varies {
        p.res.with_headers(|hdrs| hdrs.append_ntex_header(VARY, HV_VARY_ORIGIN));
      }
      return Box::pin(std::future::ready(Ok(Err(crate::HttpError::new(400, Some("Invalid Access-Control-Request-Headers")).into()))));
    }
    let mut short_circuit = false;
    if varies || matched.is_some() {
      p.res.with_data(|d, fin| {
        if varies {
          d.headers.append_ntex_header(VARY, HV_VARY_ORIGIN);
        }
        let Some(o) = matched else { return };
        d.headers.set_ntex_header(ACCESS_CONTROL_ALLOW_ORIGIN, o);
        if cfg.credentials {
          d.headers.set_ntex_header(ACCESS_CONTROL_ALLOW_CREDENTIALS, HV_TRUE);
        }
        if let Some(ref exposed) = cfg.exposed_headers_val {
          d.headers.set_ntex_header(ACCESS_CONTROL_EXPOSE_HEADERS, exposed.clone());
        }
        if is_preflight {
          if let Some(ref m) = cfg.methods_val {
            d.headers.set_ntex_header(ACCESS_CONTROL_ALLOW_METHODS, m.clone());
          }
          match (&cfg.allowed_headers_val, &req_hdrs) {
            (Some(ah), _) => d.headers.set_ntex_header(ACCESS_CONTROL_ALLOW_HEADERS, ah.clone()),
            (None, rh) => {
              if !cfg.has_allowed_headers {
                d.headers.append_ntex_header(VARY, HV_VARY_ACRH);
                if let Some(h) = rh
                  && let Ok(hv) = HeaderValue::from_bytes(h.as_bytes())
                {
                  d.headers.set_ntex_header(ACCESS_CONTROL_ALLOW_HEADERS, hv);
                }
              }
            }
          }
          if let Some(ref ma) = cfg.max_age_val {
            d.headers.set_ntex_header(ACCESS_CONTROL_MAX_AGE, ma.clone());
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
