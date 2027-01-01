use cordis_http::HostPatternSet;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllowedHosts {
  #[serde(alias = "Any")]
  Any,
  #[serde(alias = "List")]
  List(Vec<String>),
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AclConfig {
  pub allowed_hosts: Option<AllowedHosts>,
  pub deny_hosts: Vec<String>,
}
#[derive(Debug, Clone)]
pub struct AclMatcher {
  allow: HostPatternSet,
  deny: HostPatternSet,
  has_deny: bool,
}
impl AclMatcher {
  pub fn new(cfg: &AclConfig) -> Self {
    let allow = match &cfg.allowed_hosts {
      None | Some(AllowedHosts::Any) => HostPatternSet::from_acl_patterns(&["*".into()]),
      Some(AllowedHosts::List(l)) => HostPatternSet::from_acl_patterns(l),
    };
    Self { allow, deny: HostPatternSet::from_acl_patterns(&cfg.deny_hosts), has_deny: !cfg.deny_hosts.is_empty() }
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn with_allowed_hosts(&self, allowed: &AllowedHosts) -> Self {
    let allow = match allowed {
      AllowedHosts::Any => HostPatternSet::from_acl_patterns(&["*".into()]),
      AllowedHosts::List(l) => HostPatternSet::from_acl_patterns(l),
    };
    Self { allow, deny: self.deny.clone(), has_deny: self.has_deny }
  }
  #[cfg(not(target_arch = "wasm32"))]
  #[inline]
  fn is_denied(&self, raw: &str) -> bool {
    self.has_deny && self.deny.matches_host(raw)
  }
  #[inline]
  pub fn allows_host(&self, raw: &str) -> bool {
    HostPatternSet::allows_host(&self.allow, self.has_deny.then_some(&self.deny), raw)
  }
}
impl AclConfig {
  pub fn compile(&self) -> AclMatcher {
    AclMatcher::new(self)
  }
  pub fn allows_host(&self, raw: &str) -> bool {
    self.compile().allows_host(raw)
  }
}
pub(super) fn config_schema() -> cordis_spec::SchemaType {
  use cordis_spec::SchemaType;
  let sa = || SchemaType::array(SchemaType::string()).build();
  let allowed_hosts = SchemaType::union([SchemaType::one_of(["any", "Any"]), SchemaType::object().required_field("list", sa()).build(), SchemaType::object().required_field("List", sa()).build()]);
  SchemaType::object().field("allowed_hosts", allowed_hosts.optional(), false).field("deny_hosts", sa(), false).build()
}
#[cfg(not(target_arch = "wasm32"))]
type RouteAclCache = cordis_core::FastMap<(u64, usize), (std::sync::Weak<crate::RouteDescriptor>, AclMatcher)>;
#[cfg(not(target_arch = "wasm32"))]
pub fn register(ctx: &cordis_core::Context, cfg: AclConfig) -> Result<cordis_core::Disposable, cordis_core::CoreError> {
  const MAX_CACHED_ROUTES: usize = 4096;
  let global = cfg.compile();
  let deny_global = global.clone();
  let req_disp = on_request!(ctx, move |p, next| {
    if matches!(p.req.headers().get_ntex_joined(&ntex::http::header::HOST), Some(std::borrow::Cow::Borrowed(h)) if !deny_global.is_denied(h)) {
      return next();
    }
    Box::pin(std::future::ready(Ok(Err(crate::ServerError::not_found("Not Found")))))
  })?;
  let route_cache: std::sync::RwLock<RouteAclCache> = std::sync::RwLock::new(RouteAclCache::default());
  let route_disp = match ctx.on::<crate::ServerRouteCheckEvent, _>(
    move |p| {
      let host = match p.req.headers().get_ntex_joined(&ntex::http::header::HOST) {
        Some(std::borrow::Cow::Borrowed(h)) => h,
        _ => return Ok(Some(true)),
      };
      let allowed = match p.route.options.allowed_hosts {
        None => global.allows_host(host),
        Some(ref route_allowed) => {
          let key = (p.route.id, std::sync::Arc::as_ptr(&p.route) as usize);
          if let Some((weak, m)) = cordis_core::lock::read(&route_cache).get(&key)
            && weak.strong_count() > 0
          {
            m.allows_host(host)
          } else {
            let compiled = global.with_allowed_hosts(route_allowed);
            let ok = compiled.allows_host(host);
            let mut cache = cordis_core::lock::write(&route_cache);
            if cache.len() >= MAX_CACHED_ROUTES {
              cache.retain(|_, (w, _)| w.strong_count() > 0);
              if cache.len() >= MAX_CACHED_ROUTES {
                cache.clear();
              }
            }
            cache.insert(key, (std::sync::Arc::downgrade(&p.route), compiled));
            ok
          }
        }
      };
      Ok((!allowed).then_some(true))
    },
    Default::default(),
  ) {
    Ok(d) => d,
    Err(e) => {
      let _ = req_disp.dispose_sync();
      return Err(e);
    }
  };
  let (req_cleanup, route_cleanup) = (req_disp.clone(), route_disp.clone());
  match ctx.effect(move || Ok(cordis_core::EffectOutput::children(vec![req_disp, route_disp])), Some("server.acl")) {
    Ok(d) => Ok(d),
    Err(e) => {
      let _ = req_cleanup.dispose_sync();
      let _ = route_cleanup.dispose_sync();
      Err(e)
    }
  }
}
