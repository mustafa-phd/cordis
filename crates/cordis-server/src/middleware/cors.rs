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
pub(super) fn config_schema() -> cordis_spec::SchemaType {
  use cordis_spec::SchemaType;
  let (s, b, sa) = (SchemaType::string, SchemaType::boolean, super::schema_str_array);
  let origin = SchemaType::union([
    SchemaType::one_of(["any", "Any", "reflect", "Reflect"]),
    SchemaType::object().required_field("exact", s()).build(),
    SchemaType::object().required_field("Exact", s()).build(),
    SchemaType::object().required_field("list", sa()).build(),
    SchemaType::object().required_field("List", sa()).build(),
  ]);
  SchemaType::object()
    .field("origin", origin, false)
    .field("methods", sa(), false)
    .field("allowed_headers", sa().optional(), false)
    .field("exposed_headers", sa(), false)
    .field("credentials", b(), false)
    .field("max_age", super::schema_u0().optional(), false)
    .field("preflight_continue", b(), false)
    .field("options_success_status", SchemaType::integer_range(Some(100), Some(599)), false)
    .build()
}
#[cfg(not(target_arch = "wasm32"))]
mod native {
  use super::{CorsConfig, OriginPolicy};
  use ntex::http::header::*;
  type OriginPredicate = Box<dyn Fn(&str, &crate::Request) -> bool + Send + Sync>;
  enum CompiledOrigin {
    Never,
    Any,
    Reflect,
    Exact(Box<str>, HeaderValue),
    MapList(std::collections::HashMap<Box<str>, HeaderValue, cordis_core::FastBuildHasher>),
    Predicate(OriginPredicate),
  }
  #[inline]
  fn is_forbidden_origin_byte(b: u8) -> bool {
    b <= 0x20 || b >= 0x7f || matches!(b, b'/' | b',' | b'\\' | b'@' | b'?' | b'#')
  }
  #[inline]
  fn validate_origin_port(port: &[u8]) -> Option<()> {
    if port.is_empty() || port.len() > 5 {
      return None;
    }
    let mut pval = 0u32;
    for &b in port {
      let d = b.wrapping_sub(b'0');
      if d >= 10 {
        return None;
      }
      pval = pval * 10 + u32::from(d);
    }
    (pval <= u32::from(u16::MAX)).then_some(())
  }
  #[inline]
  fn check_origin_authority(auth: &[u8]) -> Option<bool> {
    if auth.is_empty() {
      return None;
    }
    if auth[0] == b'[' {
      let mut close = None;
      for (idx, &b) in auth.iter().enumerate().skip(1) {
        if is_forbidden_origin_byte(b) {
          return None;
        }
        if b == b']' {
          close = Some(idx);
          break;
        }
      }
      let close = close?;
      if close == 1 {
        return None;
      }
      let rest = &auth[close + 1..];
      if !rest.is_empty() {
        if rest[0] != b':' {
          return None;
        }
        validate_origin_port(&rest[1..])?;
      }
      return Some(false);
    }
    let (mut i, mut label_start, mut last_label_has_alpha, mut simple, mut host_end) = (0usize, 0usize, false, true, auth.len());
    while i < auth.len() {
      let b = auth[i];
      if is_forbidden_origin_byte(b) {
        return None;
      }
      if b == b':' {
        host_end = i;
        break;
      }
      if b == b'.' {
        let lb = &auth[label_start..i];
        if lb.is_empty() || lb.len() > 63 || lb[0] == b'-' || lb[lb.len() - 1] == b'-' || (lb.len() >= 4 && lb[..4].eq_ignore_ascii_case(b"xn--")) {
          simple = false;
        }
        label_start = i + 1;
        last_label_has_alpha = false;
      } else if b.is_ascii_alphabetic() {
        last_label_has_alpha = true;
      } else if !b.is_ascii_digit() && b != b'-' {
        simple = false;
      }
      i += 1;
    }
    if host_end == 0 || host_end > 253 {
      simple = false;
    } else if simple {
      let lb = &auth[label_start..host_end];
      if lb.is_empty() || lb.len() > 63 || lb[0] == b'-' || lb[lb.len() - 1] == b'-' || !last_label_has_alpha || (lb.len() >= 4 && lb[..4].eq_ignore_ascii_case(b"xn--")) {
        simple = false;
      }
    }
    if host_end < auth.len() {
      validate_origin_port(&auth[host_end + 1..])?;
    }
    Some(simple)
  }
  #[inline]
  fn validate_origin_hv(origin: &str) -> Option<HeaderValue> {
    let auth = origin.strip_prefix("https://").or_else(|| origin.strip_prefix("http://"))?;
    let simple = check_origin_authority(auth.as_bytes())?;
    let ok = simple
      || url::Url::parse(origin)
        .is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.has_host() && u.username().is_empty() && u.password().is_none() && u.path() == "/" && u.query().is_none() && u.fragment().is_none());
    ok.then(|| HeaderValue::from_bytes(origin.as_bytes()).ok()).flatten()
  }
  const WILDCARD_CREDENTIALS_ERR: &str = "CORS credentials cannot be combined with wildcard origin '*'";
  const REFLECT_CREDENTIALS_ERR: &str = "CORS credentials cannot be combined with OriginPolicy::Reflect; use Exact, List, or register_with_origin";
  const WILDCARD_FIELD_CREDENTIALS_ERR: &str = "CORS credentials cannot be combined with wildcard '*' in methods, allowed_headers, or exposed_headers";
  #[inline]
  fn has_wildcard_token(list: &[String]) -> bool {
    list.iter().any(|s| s.trim() == "*")
  }
  #[inline]
  fn validate_configured_origin(origin: &str, credentials: bool) -> Result<HeaderValue, crate::ServerError> {
    ensure!(!(credentials && origin.trim() == "*"), crate::ServerError::internal(WILDCARD_CREDENTIALS_ERR));
    validate_origin_hv(origin).ok_or_else(|| crate::ServerError::internal("invalid CORS origin"))
  }
  #[inline]
  fn strict_header_value(value: &str, field: &str) -> Result<HeaderValue, crate::ServerError> {
    ensure!(value.bytes().all(|b| (0x20..=0x7e).contains(&b)), crate::ServerError::internal(format!("invalid CORS {field}")));
    HeaderValue::from_bytes(value.as_bytes()).map_err(|_| crate::ServerError::internal(format!("invalid CORS {field}")))
  }
  struct CompiledCors {
    origin: CompiledOrigin,
    varies: bool,
    methods_val: Option<HeaderValue>,
    allowed_headers_val: Option<HeaderValue>,
    exposed_headers_val: Option<HeaderValue>,
    credentials: bool,
    max_age_val: Option<HeaderValue>,
    preflight_continue: bool,
    options_success_status: u16,
  }
  impl CompiledCors {
    fn new(cfg: CorsConfig, predicate: Option<OriginPredicate>) -> Result<Self, crate::ServerError> {
      if cfg.credentials {
        ensure!(
          !has_wildcard_token(&cfg.methods) && !cfg.allowed_headers.as_deref().is_some_and(has_wildcard_token) && !has_wildcard_token(&cfg.exposed_headers),
          crate::ServerError::internal(WILDCARD_FIELD_CREDENTIALS_ERR)
        );
      }
      let allowed_headers_val = match cfg.allowed_headers {
        Some(ref list) => Some(strict_header_value(&list.join(", "), "allowed_headers")?),
        None => None,
      };
      let varies = predicate.is_some() || !matches!(cfg.origin, OriginPolicy::Any);
      let origin = match predicate {
        Some(pred) => CompiledOrigin::Predicate(pred),
        None => match cfg.origin {
          OriginPolicy::Any => {
            ensure!(!cfg.credentials, crate::ServerError::internal(WILDCARD_CREDENTIALS_ERR));
            CompiledOrigin::Any
          }
          OriginPolicy::Reflect => {
            ensure!(!cfg.credentials, crate::ServerError::internal(REFLECT_CREDENTIALS_ERR));
            CompiledOrigin::Reflect
          }
          OriginPolicy::Exact(e) => {
            let hv = validate_configured_origin(&e, cfg.credentials)?;
            CompiledOrigin::Exact(e.into_boxed_str(), hv)
          }
          OriginPolicy::List(l) => {
            let mut map = std::collections::HashMap::with_capacity_and_hasher(l.len(), cordis_core::FastBuildHasher::default());
            for o in l {
              let hv = validate_configured_origin(&o, cfg.credentials)?;
              map.insert(o.into_boxed_str(), hv);
            }
            match map.len() {
              0 => CompiledOrigin::Never,
              1 => map.drain().next().map_or(CompiledOrigin::Never, |(k, hv)| CompiledOrigin::Exact(k, hv)),
              _ => CompiledOrigin::MapList(map),
            }
          }
        },
      };
      let methods_val = (!cfg.methods.is_empty()).then(|| strict_header_value(&cfg.methods.join(", "), "methods")).transpose()?;
      let exposed_headers_val = (!cfg.exposed_headers.is_empty()).then(|| strict_header_value(&cfg.exposed_headers.join(", "), "exposed_headers")).transpose()?;
      let max_age_val = cfg.max_age.map(|m| strict_header_value(&m.to_string(), "max_age")).transpose()?;
      Ok(Self {
        origin,
        varies,
        methods_val,
        allowed_headers_val,
        exposed_headers_val,
        credentials: cfg.credentials,
        max_age_val,
        preflight_continue: cfg.preflight_continue,
        options_success_status: cfg.options_success_status,
      })
    }
    #[inline]
    fn match_origin_hv(&self, origin: &str, req: &crate::Request) -> Option<HeaderValue> {
      match &self.origin {
        CompiledOrigin::Never => None,
        CompiledOrigin::Any => Some(HeaderValue::from_static("*")),
        CompiledOrigin::Exact(e, hv) => (e.as_ref() == origin).then(|| hv.clone()),
        CompiledOrigin::MapList(m) => m.get(origin).cloned(),
        CompiledOrigin::Reflect => validate_origin_hv(origin),
        CompiledOrigin::Predicate(pred) => {
          let hv = validate_origin_hv(origin)?;
          pred(origin, req).then_some(hv)
        }
      }
    }
  }
  fn apply_cors(cfg: &CompiledCors, req: &crate::Request, res: &crate::Response) -> Result<bool, crate::ServerError> {
    const HV_VARY_ORIGIN: HeaderValue = HeaderValue::from_static("Origin");
    let headers = req.headers();
    let origin = (!headers.is_empty()).then(|| headers.get_ntex_joined(&ORIGIN)).flatten();
    let matched = origin.as_deref().and_then(|o| cfg.match_origin_hv(o, req));
    let is_preflight = req.method().as_bytes() == b"OPTIONS" && origin.is_some() && headers.get_ntex_first(&ACCESS_CONTROL_REQUEST_METHOD).is_some();
    if is_preflight && matched.is_none() {
      let _ = res.finish_with(
        |d| {
          d.status = 403;
          d.status_text = None;
          if cfg.varies {
            d.headers.append_ntex_header(VARY, HV_VARY_ORIGIN);
          }
        },
        crate::FinalizedBody::Empty,
      );
      return Ok(true);
    }
    let reflect_req_headers = is_preflight && cfg.allowed_headers_val.is_none() && !cfg.credentials;
    let req_hdrs = reflect_req_headers.then(|| headers.get_ntex_joined(&ACCESS_CONTROL_REQUEST_HEADERS)).flatten();
    if req_hdrs.as_deref().is_some_and(|h| h.bytes().any(|b| !(0x20..=0x7e).contains(&b))) {
      cfg.varies.then(|| res.with_headers(|hdrs| hdrs.append_ntex_header(VARY, HV_VARY_ORIGIN)));
      return Err(crate::HttpError::new(400, Some("Invalid Access-Control-Request-Headers")).into());
    }
    let short_circuit = is_preflight && !cfg.preflight_continue;
    if cfg.varies || matched.is_some() {
      let apply = |h: &mut crate::Headers| {
        if cfg.varies {
          h.append_ntex_header(VARY, HV_VARY_ORIGIN);
        }
        let Some(o) = matched else { return };
        h.set_ntex_header(ACCESS_CONTROL_ALLOW_ORIGIN, o);
        if cfg.credentials {
          h.set_ntex_header(ACCESS_CONTROL_ALLOW_CREDENTIALS, HeaderValue::from_static("true"));
        }
        if let Some(ref e) = cfg.exposed_headers_val {
          h.set_ntex_header(ACCESS_CONTROL_EXPOSE_HEADERS, e.clone());
        }
        if is_preflight {
          if let Some(ref v) = cfg.methods_val {
            h.set_ntex_header(ACCESS_CONTROL_ALLOW_METHODS, v.clone());
          }
          if let Some(ref v) = cfg.allowed_headers_val {
            h.set_ntex_header(ACCESS_CONTROL_ALLOW_HEADERS, v.clone());
          }
          if let Some(ref v) = cfg.max_age_val {
            h.set_ntex_header(ACCESS_CONTROL_MAX_AGE, v.clone());
          }
          if reflect_req_headers {
            h.append_ntex_header(VARY, HeaderValue::from_static("Access-Control-Request-Headers"));
            if let Some(hv) = req_hdrs.as_deref().and_then(|v| HeaderValue::from_bytes(v.as_bytes()).ok()) {
              h.set_ntex_header(ACCESS_CONTROL_ALLOW_HEADERS, hv);
            }
          }
        }
      };
      let _ = if short_circuit {
        res.finish_with(
          |d| {
            if d.status != cfg.options_success_status {
              d.status = cfg.options_success_status;
              d.status_text = None;
            }
            apply(&mut d.headers);
          },
          crate::FinalizedBody::Empty,
        )
      } else {
        res.with_headers(apply)
      };
    }
    Ok(short_circuit)
  }
  fn middleware_compiled(cfg: CompiledCors) -> crate::HttpMiddleware {
    let cfg = std::sync::Arc::new(cfg);
    std::sync::Arc::new(move |req, res, next| {
      let cfg = std::sync::Arc::clone(&cfg);
      Box::pin(async move {
        if apply_cors(&cfg, &req, &res)? {
          return Ok(None);
        }
        next.run().await
      })
    })
  }
  fn register_compiled(ctx: &cordis_core::Context, prefix: Option<String>, cfg: CompiledCors) -> Result<cordis_core::Disposable, crate::ServerError> {
    on_request!(ctx, move |p, next| {
      if let Some(ref pfx) = prefix
        && !super::super::path_matches_prefix(p.req.path(), pfx)
      {
        return next();
      }
      match apply_cors(&cfg, &p.req, &p.res) {
        Ok(true) => Box::pin(std::future::ready(Ok(Ok(())))),
        Ok(false) => next(),
        Err(e) => Box::pin(std::future::ready(Ok(Err(e)))),
      }
    })
    .map_err(Into::into)
  }
  pub fn middleware(cfg: CorsConfig) -> crate::Res<crate::HttpMiddleware> {
    Ok(middleware_compiled(CompiledCors::new(cfg, None)?))
  }
  pub fn middleware_with_origin<F: Fn(&str, &crate::Request) -> bool + Send + Sync + 'static>(cfg: CorsConfig, predicate: F) -> crate::Res<crate::HttpMiddleware> {
    Ok(middleware_compiled(CompiledCors::new(cfg, Some(Box::new(predicate)))?))
  }
  pub fn register(ctx: &cordis_core::Context, cfg: CorsConfig) -> Result<cordis_core::Disposable, crate::ServerError> {
    register_compiled(ctx, super::super::resolve_server_prefix(ctx), CompiledCors::new(cfg, None)?)
  }
  pub fn register_with_origin<F: Fn(&str, &crate::Request) -> bool + Send + Sync + 'static>(
    ctx: &cordis_core::Context, cfg: CorsConfig, predicate: F,
  ) -> Result<cordis_core::Disposable, crate::ServerError> {
    register_compiled(ctx, super::super::resolve_server_prefix(ctx), CompiledCors::new(cfg, Some(Box::new(predicate)))?)
  }
  pub fn register_prefix(ctx: &cordis_core::Context, prefix: impl AsRef<str>, cfg: CorsConfig) -> Result<cordis_core::Disposable, crate::ServerError> {
    register_compiled(ctx, super::super::combine_server_prefix(ctx, prefix.as_ref()), CompiledCors::new(cfg, None)?)
  }
  pub fn register_prefix_with_origin<F: Fn(&str, &crate::Request) -> bool + Send + Sync + 'static>(
    ctx: &cordis_core::Context, prefix: impl AsRef<str>, cfg: CorsConfig, predicate: F,
  ) -> Result<cordis_core::Disposable, crate::ServerError> {
    register_compiled(ctx, super::super::combine_server_prefix(ctx, prefix.as_ref()), CompiledCors::new(cfg, Some(Box::new(predicate)))?)
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub use native::{middleware, middleware_with_origin, register, register_prefix, register_prefix_with_origin, register_with_origin};
