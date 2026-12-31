use crate::{
  context::RootHandle,
  fiber::FiberSnapshot,
  reflect::RealmId,
  service::MAX_ALIAS_HOPS,
  utils::{CoreError, FastMap, FastSet},
};
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ServiceKind {
  Eager,
  Lazy,
  Transient,
  Scoped,
  AsyncLazy,
  AsyncTransient,
  AsyncScoped,
  Alias,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ServiceTarget {
  pub name: String,
  pub realm: RealmId,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ServiceDecoratorInfo {
  pub fiber_id: u64,
  pub priority: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceInfo {
  pub name: String,
  pub realm: RealmId,
  pub provider_fiber_id: u64,
  pub kind: ServiceKind,
  pub alias_target: Option<ServiceTarget>,
  pub aliases: Vec<ServiceTarget>,
  pub contenders: Vec<u64>,
  pub decorators: Vec<ServiceDecoratorInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FiberInfo {
  pub id: u64,
  pub name: String,
  pub is_scoped: bool,
  pub snapshot: FiberSnapshot,
  pub provisions: Vec<String>,
  pub required: Vec<String>,
  pub optional: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyEdge {
  pub consumer_fiber_id: u64,
  pub service_name: String,
  pub realm: RealmId,
  pub required: bool,
  pub provider_fiber_id: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerSnapshot {
  pub services: Vec<ServiceInfo>,
  pub fibers: Vec<FiberInfo>,
  pub edges: Vec<DependencyEdge>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationOptions {
  pub check_pending: bool,
  pub check_failed: bool,
  pub check_dangling_aliases: bool,
  pub check_captive_scopes: bool,
}
impl Default for ValidationOptions {
  fn default() -> Self {
    Self::strict()
  }
}
impl ValidationOptions {
  pub const fn strict() -> Self {
    Self { check_pending: true, check_failed: true, check_dangling_aliases: true, check_captive_scopes: true }
  }
  pub const fn none() -> Self {
    Self { check_pending: false, check_failed: false, check_dangling_aliases: false, check_captive_scopes: false }
  }
  pub const fn with_pending(mut self, enabled: bool) -> Self {
    self.check_pending = enabled;
    self
  }
  pub const fn with_failed(mut self, enabled: bool) -> Self {
    self.check_failed = enabled;
    self
  }
  pub const fn with_dangling_aliases(mut self, enabled: bool) -> Self {
    self.check_dangling_aliases = enabled;
    self
  }
  pub const fn with_captive_scopes(mut self, enabled: bool) -> Self {
    self.check_captive_scopes = enabled;
    self
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValidationIssue {
  PendingFiber { fiber_id: u64, fiber_name: String, missing: Vec<String>, contended: Vec<String> },
  MissingRequiredDependency { fiber_id: u64, fiber_name: String, service_name: String, realm: RealmId },
  FailedFiber { fiber_id: u64, fiber_name: String, reason: String },
  DanglingAlias { alias: String, realm: RealmId, target: String, target_realm: RealmId, hop_limit_exceeded: bool },
  CaptiveScopedDependency { fiber_id: u64, fiber_name: String, service_name: String, target_service: String, realm: RealmId },
}
impl fmt::Display for ValidationIssue {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::PendingFiber { fiber_id, fiber_name, missing, contended } => match (missing.is_empty(), contended.is_empty()) {
        (true, true) => write!(f, "fiber <{fiber_name}> (#{fiber_id}) is pending"),
        (false, true) => write!(f, "fiber <{fiber_name}> (#{fiber_id}) is pending: missing {}", missing.join(", ")),
        (true, false) => write!(f, "fiber <{fiber_name}> (#{fiber_id}) is pending: contended {}", contended.join(", ")),
        (false, false) => write!(f, "fiber <{fiber_name}> (#{fiber_id}) is pending: missing {}; contended {}", missing.join(", "), contended.join(", ")),
      },
      Self::MissingRequiredDependency { fiber_id, fiber_name, service_name, .. } => write!(f, "fiber <{fiber_name}> (#{fiber_id}) has missing required dependency \"{service_name}\""),
      Self::FailedFiber { fiber_id, fiber_name, reason } => write!(f, "fiber <{fiber_name}> (#{fiber_id}) failed: {reason}"),
      Self::DanglingAlias { alias, target, hop_limit_exceeded: true, .. } => write!(f, "alias \"{alias}\" exceeded hop limit resolving \"{target}\""),
      Self::DanglingAlias { alias, target, hop_limit_exceeded: false, .. } => write!(f, "dangling alias \"{alias}\" targets missing service \"{target}\""),
      Self::CaptiveScopedDependency { fiber_id, fiber_name, service_name, target_service, .. } if service_name == target_service => {
        write!(f, "captive scoped dependency: fiber <{fiber_name}> (#{fiber_id}) depends on scoped service \"{service_name}\"")
      }
      Self::CaptiveScopedDependency { fiber_id, fiber_name, service_name, target_service, .. } => {
        write!(f, "captive scoped dependency: fiber <{fiber_name}> (#{fiber_id}) depends on scoped service \"{target_service}\" via \"{service_name}\"")
      }
    }
  }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationReport {
  pub issues: Vec<ValidationIssue>,
}
impl ValidationReport {
  pub fn is_ok(&self) -> bool {
    self.issues.is_empty()
  }
  pub fn into_result(self) -> Result<(), CoreError> {
    if self.issues.is_empty() { Ok(()) } else { Err(CoreError::ValidationFailed(self.issues.iter().map(ToString::to_string).collect())) }
  }
}

fn resolve_alias_target<'a>(svc_map: &FastMap<(&'a str, RealmId), &'a ServiceInfo>, mut cur: &'a ServiceInfo) -> Result<&'a ServiceInfo, (&'a str, RealmId, bool)> {
  for _ in 0..MAX_ALIAS_HOPS {
    let Some(target) = cur.alias_target.as_ref() else {
      return Err((cur.name.as_str(), cur.realm, false));
    };
    let Some(&next) = svc_map.get(&(target.name.as_str(), target.realm)) else {
      return Err((target.name.as_str(), target.realm, false));
    };
    if next.kind != ServiceKind::Alias {
      return Ok(next);
    }
    cur = next;
  }
  let (t_name, t_realm) = cur.alias_target.as_ref().map_or((cur.name.as_str(), cur.realm), |t| (t.name.as_str(), t.realm));
  Err((t_name, t_realm, true))
}

impl ContainerSnapshot {
  pub fn validate(&self, options: ValidationOptions) -> ValidationReport {
    let mut issues = Vec::new();
    let mut svc_map = FastMap::with_capacity_and_hasher(self.services.len(), Default::default());
    let mut singleton_providers = FastSet::default();
    for svc in &self.services {
      svc_map.insert((svc.name.as_str(), svc.realm), svc);
      if options.check_captive_scopes && matches!(svc.kind, ServiceKind::Eager | ServiceKind::Lazy | ServiceKind::AsyncLazy) {
        singleton_providers.insert(svc.provider_fiber_id);
      }
    }
    let mut fiber_map = FastMap::with_capacity_and_hasher(self.fibers.len(), Default::default());
    for fiber in &self.fibers {
      fiber_map.insert(fiber.id, fiber);
      match &fiber.snapshot {
        FiberSnapshot::Pending { missing, contended } if options.check_pending => {
          issues.push(ValidationIssue::PendingFiber { fiber_id: fiber.id, fiber_name: fiber.name.clone(), missing: missing.clone(), contended: contended.clone() });
        }
        FiberSnapshot::Failed { reason } if options.check_failed => {
          issues.push(ValidationIssue::FailedFiber { fiber_id: fiber.id, fiber_name: fiber.name.clone(), reason: reason.clone() });
        }
        _ => {}
      }
    }
    if options.check_dangling_aliases {
      for svc in &self.services {
        if svc.kind == ServiceKind::Alias
          && let Err((target, target_realm, hop_limit_exceeded)) = resolve_alias_target(&svc_map, svc)
        {
          issues.push(ValidationIssue::DanglingAlias { alias: svc.name.clone(), realm: svc.realm, target: target.to_owned(), target_realm, hop_limit_exceeded });
        }
      }
    }
    for edge in &self.edges {
      let fiber = fiber_map.get(&edge.consumer_fiber_id).copied();
      let fiber_name = || fiber.map_or_else(|| format!("fiber#{}", edge.consumer_fiber_id), |f| f.name.clone());
      if options.check_pending && edge.required && edge.provider_fiber_id.is_none() {
        issues.push(ValidationIssue::MissingRequiredDependency { fiber_id: edge.consumer_fiber_id, fiber_name: fiber_name(), service_name: edge.service_name.clone(), realm: edge.realm });
      }
      if options.check_captive_scopes
        && (fiber.is_some_and(|f| !f.is_scoped) || singleton_providers.contains(&edge.consumer_fiber_id))
        && let Some(&svc) = svc_map.get(&(edge.service_name.as_str(), edge.realm))
      {
        let terminal = if svc.kind == ServiceKind::Alias { resolve_alias_target(&svc_map, svc).ok() } else { Some(svc) };
        if let Some(target_svc) = terminal
          && matches!(target_svc.kind, ServiceKind::Scoped | ServiceKind::AsyncScoped)
        {
          issues.push(ValidationIssue::CaptiveScopedDependency {
            fiber_id: edge.consumer_fiber_id,
            fiber_name: fiber_name(),
            service_name: edge.service_name.clone(),
            target_service: target_svc.name.clone(),
            realm: target_svc.realm,
          });
        }
      }
    }
    ValidationReport { issues }
  }
}

impl RootHandle {
  pub fn services(&self) -> Vec<ServiceInfo> {
    self.ctx.inner.root.services.snapshot_services()
  }
  pub fn fibers(&self) -> Vec<FiberInfo> {
    self.ctx.inner.root.components.all_fibers(self.ctx.fiber()).into_iter().map(|f| f.inspect_info().0).collect()
  }
  pub fn container_snapshot(&self) -> ContainerSnapshot {
    let services = self.services();
    let live_fibers = self.ctx.inner.root.components.all_fibers(self.ctx.fiber());
    let (mut fibers, mut edges) = (Vec::with_capacity(live_fibers.len()), Vec::new());
    for f in live_fibers {
      let (info, f_edges) = f.inspect_info();
      fibers.push(info);
      edges.extend(f_edges);
    }
    edges.sort_unstable_by(|a, b| {
      a.consumer_fiber_id
        .cmp(&b.consumer_fiber_id)
        .then_with(|| a.service_name.cmp(&b.service_name))
        .then_with(|| a.realm.cmp(&b.realm))
        .then_with(|| a.required.cmp(&b.required))
        .then_with(|| a.provider_fiber_id.cmp(&b.provider_fiber_id))
    });
    ContainerSnapshot { services, fibers, edges }
  }
  pub fn validate(&self, options: ValidationOptions) -> ValidationReport {
    self.container_snapshot().validate(options)
  }
  pub fn validate_strict(&self) -> Result<(), CoreError> {
    self.validate(ValidationOptions::strict()).into_result()
  }
  pub async fn flush_and_validate(&self, options: ValidationOptions) -> Result<(), CoreError> {
    self.ctx.flush().await;
    self.validate(options).into_result()
  }
}
