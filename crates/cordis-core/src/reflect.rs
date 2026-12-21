//! Service registry, admission caches, isolation-aware resolution, and reflection helpers.

mod inner;
mod registry;
mod types;

#[cfg(test)]
mod tests;

pub use registry::ServiceRegistry;
pub use types::{CheckFn, Located, ServiceChangePayload, ServiceEvent, ServiceImpl, locate};

pub(crate) use inner::ServiceRegistryInner;
pub(crate) use types::{
    AdmissionCache, AdmissionEntry, LocalAdmission, NamedCacheEntry, TypedAdmissionHit,
    TypedCacheEntry,
};
