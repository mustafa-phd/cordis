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
#[inline]
fn is_valid_simple_dns_origin(origin: &str) -> bool {
  let Some(auth) = origin.strip_prefix("https://").or_else(|| origin.strip_prefix("http://")) else { return false };
  let (host, port) = match auth.as_bytes().iter().position(|&b| b == b':') {
    Some(i) => (&auth[..i], Some(&auth[i + 1..])),
    None => (auth, None),
  };
  if let Some(p) = port {
    if p.is_empty() || p.len() > 5 {
      return false;
    }
    let mut v = 0u32;
    for &b in p.as_bytes() {
      let d = b.wrapping_sub(b'0');
      if d > 9 {
        return false;
      }
      v = v * 10 + d as u32;
    }
    if v > u16::MAX as u32 {
      return false;
    }
  }
  let hb = host.as_bytes();
  if hb.is_empty() || hb.len() > 253 || hb[0] == b'.' || hb[hb.len() - 1] == b'.' {
    return false;
  }
  let (mut label_start, mut last_label_start) = (0usize, 0usize);
  for (i, &b) in hb.iter().enumerate() {
    if b == b'.' {
      let l = i - label_start;
      if l == 0 || l > 63 || hb[label_start] == b'-' || hb[i - 1] == b'-' {
        return false;
      }
      label_start = i + 1;
      last_label_start = label_start;
    } else if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
      return false;
    }
  }
  let last_len = hb.len() - last_label_start;
  last_len > 0 && last_len <= 63 && hb[last_label_start].is_ascii_lowercase() && hb[hb.len() - 1] != b'-'
}

#[cfg(not(target_arch = "wasm32"))]
enum CompiledOrigin {
  Any,
  Reflect,
  Exact(Box<str>, Option<ntex::http::header::HeaderValue>),
  SmallList(Box<[(Box<str>, ntex::http::header::HeaderValue)]>),
  MapList(std::collections::HashMap<Box<str>, ntex::http::header::HeaderValue, cordis_core::FastBuildHasher>),
}
#[cfg(not(target_arch = "wasm32"))]
struct CompiledCors {
  origin: CompiledOrigin,
  varies: bool,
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
    let varies = !matches!(cfg.origin, OriginPolicy::Any);
    let origin = match cfg.origin {
      OriginPolicy::Any => CompiledOrigin::Any,
      OriginPolicy::Reflect => CompiledOrigin::Reflect,
      OriginPolicy::Exact(e) => {
        let hv = Self::to_hv(&e);
        CompiledOrigin::Exact(e.into_boxed_str(), hv)
      }
      OriginPolicy::List(l) if l.len() <= 8 => {
        let v: Vec<(Box<str>, ntex::http::header::HeaderValue)> = l.into_iter().filter_map(|o| Self::to_hv(&o).map(|hv| (o.into_boxed_str(), hv))).collect();
        CompiledOrigin::SmallList(v.into_boxed_slice())
      }
      OriginPolicy::List(l) => {
        let mut m = std::collections::HashMap::with_capacity_and_hasher(l.len(), cordis_core::FastBuildHasher::default());
        for o in l {
          if let Some(hv) = Self::to_hv(&o) {
            m.insert(o.into_boxed_str(), hv);
          }
        }
        CompiledOrigin::MapList(m)
      }
    };
    let methods_str = cfg.methods.join(", ");
    let has_allowed_headers = cfg.allowed_headers.is_some();
    let allowed_headers_val = cfg.allowed_headers.as_ref().and_then(|a| Self::to_hv(&a.join(", ")));
    let exposed_headers_val = (!cfg.exposed_headers.is_empty()).then(|| cfg.exposed_headers.join(", ")).and_then(|s| Self::to_hv(&s));
    let max_age_val = cfg.max_age.and_then(|m| Self::to_hv(&m.to_string()));
    Self {
      origin,
      varies,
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
  #[inline]
  fn match_origin_hv(&self, origin: &str) -> Option<ntex::http::header::HeaderValue> {
    match &self.origin {
      CompiledOrigin::Any => Some(ntex::http::header::HeaderValue::from_static("*")),
      CompiledOrigin::Exact(e, hv) => (e.as_ref() == origin).then(|| hv.clone()).flatten(),
      CompiledOrigin::SmallList(l) => l.iter().find_map(|(k, hv)| (k.as_ref() == origin).then(|| hv.clone())),
      CompiledOrigin::MapList(m) => m.get(origin).cloned(),
      CompiledOrigin::Reflect => {
        let ok = is_valid_simple_dns_origin(origin)
          || (!origin.is_empty()
            && !origin.bytes().any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b',' | b'\\' | b'@' | b'?' | b'#'))
            && origin.strip_prefix("https://").or_else(|| origin.strip_prefix("http://")).is_some_and(|a| !a.is_empty() && !a.contains('/'))
            && url::Url::parse(origin).is_ok_and(|u| {
              matches!(u.scheme(), "http" | "https") && u.has_host() && u.username().is_empty() && u.password().is_none() && u.path() == "/" && u.query().is_none() && u.fragment().is_none()
            }));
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
    let varies = cfg.varies;
    let origin = p.req.headers().get_ntex_joined(&ORIGIN);
    let matched = origin.as_deref().and_then(|o| cfg.match_origin_hv(o));
    let is_preflight = p.req.method().as_bytes() == b"OPTIONS" && matched.is_some() && p.req.headers().get_ntex_first(&ACCESS_CONTROL_REQUEST_METHOD).is_some();
    let req_hdrs = (is_preflight && !cfg.has_allowed_headers).then(|| p.req.headers().get_ntex_joined(&ACCESS_CONTROL_REQUEST_HEADERS)).flatten();
    if let Some(ref h) = req_hdrs
      && (!cordis_http::is_valid_http_field_value(h) || !h.is_ascii() || h.contains('\t'))
    {
      if varies {
        p.res.with_headers(|hdrs| hdrs.append_ntex_header(VARY, HV_VARY_ORIGIN));
      }
      return Box::pin(std::future::ready(Ok(Err(crate::HttpError::new(400, Some("Invalid Access-Control-Request-Headers")).into()))));
    }
    let short_circuit = is_preflight && !cfg.preflight_continue;
    if varies || matched.is_some() {
      let apply_headers = |h: &mut crate::Headers| {
        if varies {
          h.append_ntex_header(VARY, HV_VARY_ORIGIN);
        }
        let Some(o) = matched else { return };
        h.set_ntex_header(ACCESS_CONTROL_ALLOW_ORIGIN, o);
        if cfg.credentials {
          h.set_ntex_header(ACCESS_CONTROL_ALLOW_CREDENTIALS, HV_TRUE);
        }
        if let Some(ref exposed) = cfg.exposed_headers_val {
          h.set_ntex_header(ACCESS_CONTROL_EXPOSE_HEADERS, exposed.clone());
        }
        if is_preflight {
          if let Some(ref m) = cfg.methods_val {
            h.set_ntex_header(ACCESS_CONTROL_ALLOW_METHODS, m.clone());
          }
          match (&cfg.allowed_headers_val, &req_hdrs) {
            (Some(ah), _) => h.set_ntex_header(ACCESS_CONTROL_ALLOW_HEADERS, ah.clone()),
            (None, rh) => {
              if !cfg.has_allowed_headers {
                h.append_ntex_header(VARY, HV_VARY_ACRH);
                if let Some(h_val) = rh
                  && let Ok(hv) = HeaderValue::from_bytes(h_val.as_bytes())
                {
                  h.set_ntex_header(ACCESS_CONTROL_ALLOW_HEADERS, hv);
                }
              }
            }
          }
          if let Some(ref ma) = cfg.max_age_val {
            h.set_ntex_header(ACCESS_CONTROL_MAX_AGE, ma.clone());
          }
        }
      };
      if short_circuit {
        p.res.finish_empty(cfg.options_success_status, apply_headers);
      } else {
        p.res.with_headers(apply_headers);
      }
    }
    if short_circuit { Box::pin(std::future::ready(Ok(Ok(())))) } else { next() }
  })
  .map_err(Into::into)
}
