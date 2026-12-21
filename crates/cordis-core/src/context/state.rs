#[cfg(not(target_arch = "wasm32"))]
use super::deadline::RootDeadlineCoordinator;
use super::deadline::TimeoutConfig;
use super::shutdown::ShutdownState;
use crate::component::ComponentRegistryInner;
use crate::events::EventEmitterInner;
use crate::fiber::{Fiber, FiberOptions};
use crate::lock::{read, write};
use crate::reflect::ServiceRegistryInner;
use crate::scheduler::Scheduler;
use crate::service::Service;
use serde::{Deserialize, Serialize};
use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

static NEXT_REALM_ID: AtomicU64 = AtomicU64::new(1);

/// Unique identifier for a service isolation realm (equivalent to a JS `Symbol`
/// in `ctx[Context.isolate]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RealmId(u64);

impl RealmId {
    /// Allocates a fresh globally unique [`RealmId`].
    pub fn new() -> Self {
        Self(NEXT_REALM_ID.fetch_add(1, Ordering::Relaxed))
    }

    /// Returns the raw numeric identifier.
    pub fn raw(self) -> u64 {
        self.0
    }
}

impl Default for RealmId {
    fn default() -> Self {
        Self::new()
    }
}

/// Filter predicate attached to a [`Context`] for event dispatch filtering.
pub type ContextFilter = Arc<dyn Fn(&Context) -> bool + Send + Sync>;

/// Isolation realm entry tracking both the effective [`RealmId`] and a unique
/// boundary version allocated on every `isolate` / `isolate_named` call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IsolateEntry {
    pub(crate) realm: RealmId,
    pub(crate) version: u64,
}

pub(crate) type TypedIsolateMap = HashMap<TypeId, (&'static str, RealmId)>;
pub(crate) type NamedIsolateMap = HashMap<String, IsolateEntry>;
pub(crate) type InterceptMap = HashMap<String, Arc<Vec<Arc<dyn Any + Send + Sync>>>>;
pub(crate) type MetaMap = HashMap<String, Arc<dyn Any + Send + Sync>>;

/// Shared state owned by the root [`Context`] and referenced by all derived contexts.
pub(crate) struct RootState {
    pub(crate) scheduler: Scheduler,
    pub(crate) service_epochs: RwLock<HashMap<String, Arc<AtomicU64>>>,
    pub(crate) root_realms: RwLock<HashMap<String, RealmId>>,
    pub(crate) root_realms_typed: RwLock<HashMap<TypeId, RealmId>>,
    pub(crate) services: Arc<ServiceRegistryInner>,
    pub(crate) components: Arc<ComponentRegistryInner>,
    pub(crate) events: Arc<EventEmitterInner>,
    pub(crate) timeouts: RwLock<TimeoutConfig>,
    pub(crate) shutdown: Mutex<ShutdownState>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) deadlines: RootDeadlineCoordinator,
}

impl RootState {
    #[inline]
    pub(crate) fn service_epoch_counter(&self, name: &str) -> Arc<AtomicU64> {
        {
            let epochs = read(&self.service_epochs);
            if let Some(counter) = epochs.get(name) {
                return Arc::clone(counter);
            }
        }
        let mut epochs = write(&self.service_epochs);
        Arc::clone(
            epochs
                .entry(name.to_owned())
                .or_insert_with(|| Arc::new(AtomicU64::new(1))),
        )
    }

    #[inline]
    pub(crate) fn bump_service_epoch(&self, name: &str) {
        {
            let epochs = read(&self.service_epochs);
            if let Some(counter) = epochs.get(name) {
                counter.fetch_add(1, Ordering::Release);
                return;
            }
        }
        let mut epochs = write(&self.service_epochs);
        epochs
            .entry(name.to_owned())
            .or_insert_with(|| Arc::new(AtomicU64::new(1)))
            .fetch_add(1, Ordering::Release);
    }

    pub(crate) fn bump_service_epochs<'a>(&self, names: impl IntoIterator<Item = &'a str>) {
        let mut missing: Vec<&'a str> = Vec::new();
        {
            let epochs = read(&self.service_epochs);
            for name in names {
                if let Some(counter) = epochs.get(name) {
                    counter.fetch_add(1, Ordering::Release);
                } else {
                    missing.push(name);
                }
            }
        }
        if !missing.is_empty() {
            let mut epochs = write(&self.service_epochs);
            for name in missing {
                epochs
                    .entry(name.to_owned())
                    .or_insert_with(|| Arc::new(AtomicU64::new(1)))
                    .fetch_add(1, Ordering::Release);
            }
        }
    }

    pub(crate) fn get_or_create_root_realm(&self, name: &str) -> RealmId {
        {
            let realms = read(&self.root_realms);
            if let Some(&realm) = realms.get(name) {
                return realm;
            }
        }
        let mut realms = write(&self.root_realms);
        *realms.entry(name.to_owned()).or_default()
    }

    pub(crate) fn get_root_realm(&self, name: &str) -> Option<RealmId> {
        let realms = read(&self.root_realms);
        realms.get(name).copied()
    }

    pub(crate) fn get_or_create_root_realm_typed<S: Service>(&self) -> RealmId {
        let type_id = TypeId::of::<S>();
        {
            let typed = read(&self.root_realms_typed);
            if let Some(&realm) = typed.get(&type_id) {
                return realm;
            }
        }
        let realm = self.get_or_create_root_realm(S::NAME);
        let mut typed = write(&self.root_realms_typed);
        typed.insert(type_id, realm);
        realm
    }

    pub(crate) fn get_root_realm_typed<S: Service>(&self) -> Option<RealmId> {
        let type_id = TypeId::of::<S>();
        {
            let typed = read(&self.root_realms_typed);
            if let Some(&realm) = typed.get(&type_id) {
                return Some(realm);
            }
        }
        self.get_root_realm(S::NAME)
    }

    /// Resolves per-fiber timeout options against this root's defaults.
    ///
    /// - `None` inherits the root default.
    /// - `Some(Duration::ZERO)` explicitly disables the timeout for this fiber.
    /// - `Some(d)` with `d > 0` overrides the root default.
    pub(crate) fn resolve_fiber_options(&self, mut options: FiberOptions) -> (FiberOptions, bool) {
        let cfg = read(&self.timeouts);
        options.apply_timeout = match options.apply_timeout {
            None => cfg.apply_timeout,
            Some(d) if d.is_zero() => None,
            Some(d) => Some(d),
        };
        options.dispose_timeout = match options.dispose_timeout {
            None => cfg.dispose_timeout,
            Some(d) if d.is_zero() => None,
            Some(d) => Some(d),
        };
        let use_root_deadlines = if options.sleep.is_none() {
            if cfg.using_default_sleep {
                true
            } else {
                options.sleep = cfg.sleep.clone();
                false
            }
        } else {
            false
        };
        (options, use_root_deadlines)
    }
}

/// Acyclic base scope captured by a [`Fiber`] without retaining a strong back-pointer
/// to the fiber itself.
pub(crate) struct BaseContextScope {
    pub(crate) isolate_typed: Arc<TypedIsolateMap>,
    pub(crate) isolate_named: Arc<NamedIsolateMap>,
    pub(crate) intercept: Arc<InterceptMap>,
    pub(crate) filter: Option<ContextFilter>,
    pub(crate) meta: Arc<MetaMap>,
}

impl BaseContextScope {
    pub(crate) fn from_context(ctx: &Context) -> Self {
        Self {
            isolate_typed: Arc::clone(&ctx.inner.isolate_typed),
            isolate_named: Arc::clone(&ctx.inner.isolate_named),
            intercept: Arc::clone(&ctx.inner.intercept),
            filter: ctx.inner.filter.clone(),
            meta: Arc::clone(&ctx.inner.meta),
        }
    }

    #[inline]
    pub(crate) fn isolate_named(&self) -> &Arc<NamedIsolateMap> {
        &self.isolate_named
    }

    #[inline]
    pub(crate) fn isolate_version(&self, name: &str) -> Option<u64> {
        if self.isolate_named.is_empty() {
            return None;
        }
        self.isolate_named.get(name).map(|entry| entry.version)
    }

    #[inline]
    pub(crate) fn realm_of(&self, root: &RootState, name: &str) -> Option<RealmId> {
        if !self.isolate_named.is_empty()
            && let Some(entry) = self.isolate_named.get(name)
        {
            return Some(entry.realm);
        }
        root.get_root_realm(name)
    }

    #[inline]
    pub(crate) fn realm_of_or_init(&self, root: &RootState, name: &str) -> RealmId {
        if !self.isolate_named.is_empty()
            && let Some(entry) = self.isolate_named.get(name)
        {
            return entry.realm;
        }
        root.get_or_create_root_realm(name)
    }
}

pub(crate) struct ContextNode {
    pub(crate) root: Arc<RootState>,
    pub(crate) fiber: Fiber,
    pub(crate) generation: u64,
    pub(crate) isolate_typed: Arc<TypedIsolateMap>,
    pub(crate) isolate_named: Arc<NamedIsolateMap>,
    pub(crate) intercept: Arc<InterceptMap>,
    pub(crate) shadow: Option<Arc<ContextNode>>,
    pub(crate) filter: Option<ContextFilter>,
    pub(crate) meta: Arc<MetaMap>,
}

/// Immutable, `Arc`-linked scope chain through which a component interacts with
/// services, isolation realms, interception metadata, events, and child fibers.
///
/// Cloning a `Context` is an inexpensive `Arc` bump. All derivation methods
/// (`extend`, `isolate`, `intercept`, `with_filter`) return a new child
/// `Context` without mutating the parent.
#[derive(Clone)]
pub struct Context {
    pub(crate) inner: Arc<ContextNode>,
}

impl Default for Context {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Context <{}>", self.inner.fiber.name())
    }
}
