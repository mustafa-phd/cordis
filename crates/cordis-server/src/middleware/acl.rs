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
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn compile_allowed_hosts(allowed: &AllowedHosts) -> HostPatternSet {
  match allowed {
    AllowedHosts::Any => HostPatternSet::from_acl_patterns(&["*".into()]),
    AllowedHosts::List(l) => HostPatternSet::from_acl_patterns(l),
  }
}
impl AclMatcher {
  pub fn new(cfg: &AclConfig) -> Self {
    let allow = match &cfg.allowed_hosts {
      None | Some(AllowedHosts::Any) => HostPatternSet::from_acl_patterns(&["*".into()]),
      Some(AllowedHosts::List(l)) => HostPatternSet::from_acl_patterns(l),
    };
    Self { allow, deny: HostPatternSet::from_acl_patterns(&cfg.deny_hosts), has_deny: !cfg.deny_hosts.is_empty() }
  }
  #[inline]
  pub fn allows_host_with_allow(&self, allow: &HostPatternSet, raw: &str) -> bool {
    HostPatternSet::allows_host(allow, self.has_deny.then_some(&self.deny), raw)
  }
  #[cfg(not(target_arch = "wasm32"))]
  #[inline]
  fn allows_request_entry(&self, raw: &str, check: &crate::server::dispatch::EntryHostCheck) -> bool {
    if self.allows_host(raw) {
      return true;
    }
    if check.is_options_star() || !check.has_route_host_acl() {
      return false;
    }
    static WILDCARD_ALLOW: std::sync::LazyLock<HostPatternSet> = std::sync::LazyLock::new(|| HostPatternSet::from_acl_patterns(&["*".into()]));
    self.allows_host_with_allow(&WILDCARD_ALLOW, raw) && check.route_override_allows_host(|allow| self.allows_host_with_allow(allow, raw))
  }
  #[inline]
  pub fn allows_host(&self, raw: &str) -> bool {
    self.allows_host_with_allow(&self.allow, raw)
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
pub(crate) struct ServerHostCheckEvent;

#[cfg(not(target_arch = "wasm32"))]
impl cordis_core::EventKey for ServerHostCheckEvent {
  const NAME: &'static str = "server/host-check";
  type Mode = cordis_core::SyncMode;
  type Payload = crate::server::dispatch::EntryHostCheck;
  type Output = Option<bool>;
}

#[cfg(not(target_arch = "wasm32"))]
pub fn register(ctx: &cordis_core::Context, cfg: AclConfig) -> Result<cordis_core::Disposable, cordis_core::CoreError> {
  let global = std::sync::Arc::new(cfg.compile());
  let req_global = std::sync::Arc::clone(&global);
  let req_disp = ctx.on::<ServerHostCheckEvent, _>(
    move |p| {
      let allowed = matches!(
        p.req().headers().get_ntex_joined(&ntex::http::header::HOST),
        Some(std::borrow::Cow::Borrowed(h)) if req_global.allows_request_entry(h, p)
      );
      Ok((!allowed).then_some(true))
    },
    Default::default(),
  )?;
  let route_disp = match ctx.on::<crate::ServerRouteCheckEvent, _>(
    move |p| {
      let Some(std::borrow::Cow::Borrowed(host)) = p.req.headers().get_ntex_joined(&ntex::http::header::HOST) else {
        return Ok(Some(true));
      };
      let allowed = match p.route.compiled_allowed_hosts() {
        None => global.allows_host(host),
        Some(allow) => global.allows_host_with_allow(allow, host),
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
