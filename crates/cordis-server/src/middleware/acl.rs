use cordis_http::HostPatternSet;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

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
const SIMPLE_DNS_LUT: [u8; 256] = {
  let (mut t, mut i) = ([1u8; 256], 0usize);
  while i < 256 {
    let b = i as u8;
    t[i] = !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.') as u8;
    i += 1;
  }
  t
};
#[inline]
fn is_simple_lower_dns_host(b: &[u8]) -> bool {
  !b.is_empty() && b[0] != b'.' && b[b.len() - 1] != b'.' && crate::http::scan_lut_or(b, &SIMPLE_DNS_LUT) == 0
}
#[derive(Debug, Clone)]
pub struct AclMatcher {
  allow: HostPatternSet,
  deny: HostPatternSet,
  has_deny: bool,
  allow_any: bool,
  deny_exact_mask: u64,
  deny_exact: HashSet<Box<str>>,
}
impl AclMatcher {
  pub fn new(cfg: &AclConfig) -> Self {
    let allow_any = matches!(&cfg.allowed_hosts, None | Some(AllowedHosts::Any));
    let allow = match &cfg.allowed_hosts {
      None | Some(AllowedHosts::Any) => HostPatternSet::from_acl_patterns(&["*".into()]),
      Some(AllowedHosts::List(l)) => HostPatternSet::from_acl_patterns(l),
    };
    let (mut deny_exact_mask, mut deny_exact) = (0u64, HashSet::new());
    if allow_any && !cfg.deny_hosts.is_empty() && cfg.deny_hosts.iter().all(|h| is_simple_lower_dns_host(h.as_bytes())) {
      deny_exact.reserve(cfg.deny_hosts.len());
      for h in &cfg.deny_hosts {
        deny_exact_mask |= 1u64 << h.len().min(63);
        deny_exact.insert(Box::from(h.as_str()));
      }
    }
    Self { allow, deny: HostPatternSet::from_acl_patterns(&cfg.deny_hosts), has_deny: !cfg.deny_hosts.is_empty(), allow_any, deny_exact_mask, deny_exact }
  }
  #[inline]
  pub fn allows_host(&self, raw: &str) -> bool {
    let b = raw.as_bytes();
    bail_if!(self.allow_any && self.deny_exact_mask != 0 && is_simple_lower_dns_host(b), (self.deny_exact_mask & (1u64 << b.len().min(63))) == 0 || !self.deny_exact.contains(raw));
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
pub(crate) fn config_schema() -> cordis_spec::SchemaType {
  use cordis_spec::SchemaType;
  let sa = || SchemaType::array(SchemaType::string()).build();
  let allowed_hosts = SchemaType::union([SchemaType::one_of(["any", "Any"]), SchemaType::object().required_field("list", sa()).build(), SchemaType::object().required_field("List", sa()).build()]);
  SchemaType::object().field("allowed_hosts", allowed_hosts.optional(), false).field("deny_hosts", sa(), false).build()
}
#[cfg(not(target_arch = "wasm32"))]
pub fn register(ctx: &cordis_core::Context, cfg: AclConfig) -> Result<cordis_core::Disposable, cordis_core::CoreError> {
  let matcher = cfg.compile();
  on_request!(ctx, move |p, next| {
    bail_if!(matches!(p.req.headers().get_ntex_joined(&ntex::http::header::HOST), Some(std::borrow::Cow::Borrowed(h)) if matcher.allows_host(h)), next());
    Box::pin(std::future::ready(Ok(Err(crate::ServerError::not_found("Not Found")))))
  })
}
