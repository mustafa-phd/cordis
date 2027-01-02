use cordis_http::HostPatternSet;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AllowedHosts {
  Any,
  List(Vec<String>),
  Loopback,
}
impl<'de> Deserialize<'de> for AllowedHosts {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    if !d.is_human_readable() {
      #[derive(Deserialize)]
      #[serde(rename_all = "snake_case")]
      enum AllowedHostsWire {
        Any,
        List(Vec<String>),
        Loopback,
      }
      return Ok(match AllowedHostsWire::deserialize(d)? {
        AllowedHostsWire::Any => Self::Any,
        AllowedHostsWire::List(l) => Self::List(l),
        AllowedHostsWire::Loopback => Self::Loopback,
      });
    }
    struct Visitor;
    impl<'de> serde::de::Visitor<'de> for Visitor {
      type Value = AllowedHosts;
      fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a boolean, \"any\", \"loopback\", a string array, or a tagged {\"list\": [...]} object")
      }
      fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
        Ok(if v { AllowedHosts::Any } else { AllowedHosts::Loopback })
      }
      fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
        match v {
          "any" | "Any" => Ok(AllowedHosts::Any),
          "loopback" | "Loopback" => Ok(AllowedHosts::Loopback),
          _ => Err(E::unknown_variant(v, &["any", "Any", "loopback", "Loopback"])),
        }
      }
      fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut list = Vec::with_capacity(seq.size_hint().unwrap_or(0));
        while let Some(item) = seq.next_element::<String>()? {
          list.push(item);
        }
        Ok(AllowedHosts::List(list))
      }
      fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let Some(key) = map.next_key::<String>()? else {
          return Err(serde::de::Error::invalid_length(0, &"a tagged {\"list\": [...]} object"));
        };
        if key != "list" && key != "List" {
          return Err(serde::de::Error::unknown_field(&key, &["list", "List"]));
        }
        let list = map.next_value::<Vec<String>>()?;
        if map.next_key::<serde::de::IgnoredAny>()?.is_some() {
          return Err(serde::de::Error::custom("expected a single-key tagged AllowedHosts object"));
        }
        Ok(AllowedHosts::List(list))
      }
    }
    d.deserialize_any(Visitor)
  }
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AclConfig {
  #[serde(alias = "allowedHosts")]
  pub allowed_hosts: Option<AllowedHosts>,
  pub deny_hosts: Vec<String>,
}
#[derive(Debug, Clone)]
pub struct AclMatcher {
  allow: HostPatternSet,
  deny: HostPatternSet,
  has_deny: bool,
}
pub(crate) fn compile_allowed_hosts(allowed: &AllowedHosts) -> HostPatternSet {
  match allowed {
    AllowedHosts::Any => HostPatternSet::from_acl_patterns(&["*".into()]),
    AllowedHosts::Loopback => HostPatternSet::from_acl_patterns(&["localhost".into(), "127.0.0.1".into(), "::1".into()]),
    AllowedHosts::List(l) => {
      let mut patterns = Vec::with_capacity(l.len() + 3);
      patterns.extend_from_slice(l);
      patterns.push("localhost".into());
      patterns.push("127.0.0.1".into());
      patterns.push("::1".into());
      HostPatternSet::from_acl_patterns(&patterns)
    }
  }
}
impl AclMatcher {
  pub fn new(cfg: &AclConfig) -> Self {
    let allow = cfg.allowed_hosts.as_ref().map_or_else(|| HostPatternSet::from_acl_patterns(&["*".into()]), compile_allowed_hosts);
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
  let sa = super::schema_str_array;
  let allowed_hosts = SchemaType::union([
    SchemaType::boolean(),
    sa(),
    SchemaType::one_of(["any", "Any", "loopback", "Loopback"]),
    SchemaType::object().required_field("list", sa()).build(),
    SchemaType::object().required_field("List", sa()).build(),
  ]);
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
#[allow(clippy::needless_pass_by_value)]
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
