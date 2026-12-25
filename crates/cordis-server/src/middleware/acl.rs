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
#[inline]
fn is_simple_lower_hostname(s: &str) -> bool {
  let b = s.as_bytes();
  if b.is_empty() || b[0] == b'.' || b[b.len() - 1] == b'.' {
    return false;
  }
  let mut has_alpha = false;
  for &c in b {
    if c.is_ascii_lowercase() {
      has_alpha = true;
    } else if !(c.is_ascii_digit() || c == b'.' || c == b'-') {
      return false;
    }
  }
  has_alpha
}

#[derive(Debug, Clone)]
pub struct AclMatcher {
  allow: HostPatternSet,
  deny: HostPatternSet,
  allow_any: bool,
  has_deny: bool,
  allow_exact: Box<[Box<str>]>,
  deny_exact: Box<[Box<str>]>,
  deny_exact_only: bool,
}
impl AclMatcher {
  pub fn new(cfg: &AclConfig) -> Self {
    let mut allow_exact = Vec::new();
    let allow_any = matches!(&cfg.allowed_hosts, None | Some(AllowedHosts::Any));
    let allow = match &cfg.allowed_hosts {
      None | Some(AllowedHosts::Any) => HostPatternSet::from_acl_patterns(&["*".into()]),
      Some(AllowedHosts::List(l)) => {
        if l.len() <= 16 {
          for p in l {
            let trimmed = p.trim().to_ascii_lowercase();
            if is_simple_lower_hostname(&trimmed) {
              allow_exact.push(trimmed.into_boxed_str());
            }
          }
        }
        HostPatternSet::from_acl_patterns(l)
      }
    };
    let mut deny_exact = Vec::new();
    let mut deny_exact_only = cfg.deny_hosts.len() <= 16;
    if deny_exact_only {
      for p in &cfg.deny_hosts {
        let trimmed = p.trim().to_ascii_lowercase();
        if is_simple_lower_hostname(&trimmed) {
          deny_exact.push(trimmed.into_boxed_str());
        } else {
          deny_exact_only = false;
          deny_exact.clear();
          break;
        }
      }
    }
    Self {
      allow,
      deny: HostPatternSet::from_acl_patterns(&cfg.deny_hosts),
      allow_any,
      has_deny: !cfg.deny_hosts.is_empty(),
      allow_exact: allow_exact.into_boxed_slice(),
      deny_exact: deny_exact.into_boxed_slice(),
      deny_exact_only,
    }
  }
  #[inline]
  pub fn allows_host(&self, raw: &str) -> bool {
    if (self.allow_any || !self.allow_exact.is_empty()) && self.deny_exact_only && is_simple_lower_hostname(raw) && (self.allow_any || self.allow_exact.iter().any(|h| h.as_ref() == raw)) {
      return !self.has_deny || !self.deny_exact.iter().any(|h| h.as_ref() == raw);
    }
    self.allow.matches_host(raw) && (!self.has_deny || !self.deny.matches_host(raw))
  }
}
impl AclConfig {
  impl_delegators! {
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
