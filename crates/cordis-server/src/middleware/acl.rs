use cordis_http::HostPatternSet;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllowedHosts {
  Any,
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
  #[inline]
  pub fn allows_host(&self, raw: &str) -> bool {
    HostPatternSet::allows_host(&self.allow, self.has_deny.then_some(&self.deny), raw)
  }
}
impl AclConfig {
  cordis_http::fwd_methods! {
    pub fn compile(&self) -> AclMatcher => AclMatcher::new(self);
    pub fn allows_host(&self, raw: &str) -> bool => self.compile().allows_host(raw);
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub fn register(ctx: &cordis_core::Context, cfg: AclConfig) -> Result<cordis_core::Disposable, cordis_core::CoreError> {
  let matcher = cfg.compile();
  on_request!(ctx, move |p, next| {
    if let Some(std::borrow::Cow::Borrowed(h)) = p.req.headers().get_ntex_joined(&ntex::http::header::HOST)
      && matcher.allows_host(h)
    {
      next()
    } else {
      Box::pin(std::future::ready(Ok(Err(crate::ServerError::not_found("Not Found")))))
    }
  })
}
