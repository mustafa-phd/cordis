//! Component definitions, dependency declarations, indexed dependency graph, and component registry.

mod events;
mod graph;
mod registry;
mod spec;

pub use events::{
    ErrorEvent, FiberErrorReport, FiberLifecycleEvent, ReplaceEvent, StatusChange, StatusEvent,
};
pub use registry::ComponentRegistry;
pub use spec::{Component, ComponentExecutor, ComponentRuntime, ConfigValidator, Inject};

pub(crate) use registry::ComponentRegistryInner;
