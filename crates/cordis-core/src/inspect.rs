use crate::{context::RootHandle, fiber::FiberSnapshot, reflect::RealmId};
use serde::{Deserialize, Serialize};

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
pub struct DecoratorInfo {
  pub id: u64,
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
  pub decorators: Vec<DecoratorInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FiberInfo {
  pub id: u64,
  pub name: String,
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
}
