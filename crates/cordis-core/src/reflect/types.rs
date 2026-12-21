use crate::context::{Context, RealmId};
use crate::diagnostics::{Place, Timestamp};
use crate::events::{EventKey, SyncMode};
use crate::fiber::Fiber;
use crate::lock::{lock, read, write};
use crate::scheduler::push_waker_dedup;
use crate::service::Service;
use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context as TaskContext, Poll, Waker};

/// Availability predicate evaluated in a dependent fiber's context before admitting it.
pub type CheckFn = Arc<dyn Fn(&Context) -> bool + Send + Sync>;

/// Event emitted on [`super::ServiceRegistry`] when a service binding is refreshed in a realm.
pub struct ServiceEvent;
impl EventKey for ServiceEvent {
    const NAME: &'static str = "service";
    type Mode = SyncMode;
    type Payload = ServiceChangePayload;
    type Output = ();
}

/// Payload for [`ServiceEvent`].
#[derive(Clone)]
pub struct ServiceChangePayload {
    pub name: String,
    pub realm: Option<RealmId>,
    pub present: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PropertyKind {
    Service,
    Accessor,
}

impl PropertyKind {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Service => "service",
            Self::Accessor => "accessor",
        }
    }
}

/// Active service implementation record stored in `ServiceRegistry`.
pub struct ServiceImpl {
    pub(crate) id: u64,
    pub(crate) name: String,
    pub(crate) type_id: TypeId,
    pub(crate) ctx: Context,
    pub(crate) isolate: RealmId,
    pub(crate) place: Place,
    pub(crate) registered_at: Timestamp,
    pub(crate) value: RwLock<Arc<dyn Any + Send + Sync>>,
    pub(crate) value_epoch: AtomicU64,
    pub(crate) check: Option<CheckFn>,
    pub(crate) dependents: Mutex<HashMap<u64, Fiber>>,
    pub(crate) contenders: Mutex<HashMap<u64, Fiber>>,
    pub(crate) release_waiters: Mutex<Vec<Waker>>,
}

impl ServiceImpl {
    /// Returns the source call-site location where this service was registered.
    #[inline]
    pub fn place(&self) -> Place {
        self.place
    }

    /// Returns the timestamp when this service was registered.
    #[inline]
    pub fn registered_at(&self) -> Timestamp {
        self.registered_at
    }

    pub(crate) fn value(&self) -> Arc<dyn Any + Send + Sync> {
        Arc::clone(&read(&self.value))
    }

    #[inline]
    pub(crate) fn value_epoch(&self) -> u64 {
        self.value_epoch.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn value_with_epoch(&self) -> (Arc<dyn Any + Send + Sync>, u64) {
        let guard = read(&self.value);
        let epoch = self.value_epoch.load(Ordering::Acquire);
        (Arc::clone(&guard), epoch)
    }

    pub(crate) fn set_value(&self, val: Arc<dyn Any + Send + Sync>) {
        let mut guard = write(&self.value);
        *guard = val;
        self.value_epoch.fetch_add(1, Ordering::Release);
    }

    pub(crate) fn add_dependent(&self, fiber: Fiber) {
        let mut deps = lock(&self.dependents);
        deps.entry(fiber.id()).or_insert(fiber);
    }

    pub(crate) fn remove_dependent(&self, fiber_id: u64) -> bool {
        let (removed, now_empty, waiters) = {
            let mut deps = lock(&self.dependents);
            let removed = deps.remove(&fiber_id).is_some();
            let now_empty = deps.is_empty();
            let waiters = if removed && now_empty {
                std::mem::take(&mut *lock(&self.release_waiters))
            } else {
                Vec::new()
            };
            (removed, now_empty, waiters)
        };
        if removed && now_empty {
            for waker in waiters {
                waker.wake();
            }
            self.ctx.fiber().wake_release_waiters();
            self.ctx.inner.root.scheduler.wake_all();
        }
        removed && now_empty
    }

    pub(crate) fn has_dependents(&self) -> bool {
        !lock(&self.dependents).is_empty()
    }

    pub(crate) fn wait_until_released(self: &Arc<Self>) -> WaitImplReleased {
        WaitImplReleased {
            impl_: Arc::clone(self),
        }
    }
}

pub(crate) struct WaitImplReleased {
    impl_: Arc<ServiceImpl>,
}

impl Future for WaitImplReleased {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
        if !self.impl_.has_dependents() {
            return Poll::Ready(());
        }
        {
            let mut waiters = lock(&self.impl_.release_waiters);
            push_waker_dedup(&mut waiters, cx.waker());
        }
        if !self.impl_.has_dependents() {
            return Poll::Ready(());
        }
        Poll::Pending
    }
}

/// Result of [`locate`], identifying the admitting fiber and/or resolved service implementation.
pub struct Located {
    /// The fiber declaring `name` in its `inject`/committed view (`None` for own provisions).
    pub fiber: Option<Fiber>,
    /// The active [`ServiceImpl`] reached by this access (`None` if the declaring fiber is inactive).
    pub impl_: Option<Arc<ServiceImpl>>,
}

/// Precomputed admission entry cached per fiber for O(1) service resolution.
#[derive(Clone)]
pub(crate) struct AdmissionEntry {
    pub(crate) fiber: Option<Fiber>,
    pub(crate) impl_: Option<Arc<ServiceImpl>>,
}

impl AdmissionEntry {
    #[inline]
    pub(crate) fn to_located(&self) -> Located {
        Located {
            fiber: self.fiber.clone(),
            impl_: self.impl_.clone(),
        }
    }
}

/// Per-fiber local admission overrides (no inherited ancestor entries).
#[derive(Default)]
pub(crate) struct LocalAdmission {
    /// Own provisions matching `base_scope.realm_of(root, name)`.
    pub(crate) own_provisions: HashMap<String, AdmissionEntry>,
    /// Own `committed` (when active) or `inject` (when inactive) entries.
    pub(crate) own_inject: HashMap<String, AdmissionEntry>,
    /// Service names where this fiber introduced an isolation boundary relative to its parent,
    /// mapping `service_name -> isolated RealmId`.
    pub(crate) isolated_from_parent: HashMap<String, RealmId>,
}

/// Per-service epoch-validated cached named admission entry.
pub(crate) struct NamedCacheEntry {
    pub(crate) counter: Arc<AtomicU64>,
    pub(crate) epoch: u64,
    pub(crate) entry: Option<AdmissionEntry>,
}

/// Per-service epoch-validated cached typed admission entry, including resolved realm
/// and value snapshot validated by `ServiceImpl::value_epoch`.
pub(crate) struct TypedCacheEntry {
    pub(crate) counter: Arc<AtomicU64>,
    pub(crate) epoch: u64,
    pub(crate) realm: Option<RealmId>,
    pub(crate) entry: Option<AdmissionEntry>,
    pub(crate) cached_value: Option<(u64, Arc<dyn Any + Send + Sync>)>,
}

/// Result of a fast typed admission lookup returning the resolved implementation and
/// already-validated value snapshot without acquiring `ServiceImpl::value` in steady state.
pub(crate) struct TypedAdmissionHit {
    pub(crate) realm: Option<RealmId>,
    pub(crate) impl_: Option<Arc<ServiceImpl>>,
    pub(crate) value: Option<Arc<dyn Any + Send + Sync>>,
}

/// Lazy per-service epoch-validated per-fiber admission lookup cache (including negative hits).
#[derive(Default)]
pub(crate) struct AdmissionCache {
    pub(crate) named: HashMap<String, NamedCacheEntry>,
    pub(crate) typed: HashMap<TypeId, TypedCacheEntry>,
}

/// Resolves an access to service `name` from the def-site `ctx` in O(1) time.
///
/// Mirrors `packages/core/src/reflect.ts:L119-L142`:
/// - `Some(Located { fiber: None, impl_: Some(impl_) })`: a fiber provides the impl itself in the same isolation realm.
/// - `Some(Located { fiber: Some(fiber), impl_: Some(impl_) })`: the impl comes from the committed view of `fiber`.
/// - `Some(Located { fiber: Some(fiber), impl_: None })`: `fiber` declares the service but has no active execution.
/// - `None`: no fiber declares the service, or the walk crosses an isolation boundary for `name`.
pub fn locate(ctx: &Context, name: &str) -> Option<Located> {
    let fiber = ctx.fiber();
    let base_scope = fiber.base_scope();
    let same_isolate = Arc::ptr_eq(&ctx.inner.isolate_named, base_scope.isolate_named())
        || ctx.isolate_version(name) == base_scope.isolate_version(name);

    if same_isolate {
        return fiber.lookup_admission_named(name);
    }

    // `ctx` introduced an isolation boundary for `name` relative to its own fiber:
    // only own provisions matching `ctx`'s realm are visible; `inject` and ancestors are blocked.
    let key = ctx.realm_of(name);
    fiber.find_provision(name, key).map(|provision| Located {
        fiber: None,
        impl_: Some(provision),
    })
}

#[derive(Default)]
pub(crate) struct TestOverrides {
    by_realm: RwLock<HashMap<RealmId, Arc<ServiceImpl>>>,
    by_typed: RwLock<HashMap<(TypeId, RealmId), Arc<ServiceImpl>>>,
}

impl TestOverrides {
    #[inline]
    pub(crate) fn get_by_realm(&self, key: RealmId) -> Option<Arc<ServiceImpl>> {
        read(&self.by_realm).get(&key).cloned()
    }

    #[inline]
    pub(crate) fn get_by_typed<S: Service>(&self, key: RealmId) -> Option<Arc<ServiceImpl>> {
        {
            let typed = read(&self.by_typed);
            if let Some(impl_) = typed.get(&(TypeId::of::<S>(), key)) {
                return Some(Arc::clone(impl_));
            }
        }
        read(&self.by_realm).get(&key).cloned()
    }

    pub(crate) fn set_override(&self, key: RealmId, type_id: TypeId, impl_: Arc<ServiceImpl>) {
        let stale_typed = {
            let mut by_realm = write(&self.by_realm);
            let stale = by_realm.get(&key).and_then(|existing| {
                (existing.type_id != type_id).then_some((existing.type_id, existing.id))
            });
            by_realm.insert(key, Arc::clone(&impl_));
            stale
        };
        {
            let mut by_typed = write(&self.by_typed);
            if let Some((stale_type_id, stale_id)) = stale_typed
                && by_typed
                    .get(&(stale_type_id, key))
                    .is_some_and(|cur| cur.id == stale_id)
            {
                by_typed.remove(&(stale_type_id, key));
            }
            by_typed.insert((type_id, key), impl_);
        }
    }

    pub(crate) fn remove(&self, key: RealmId) -> Option<Arc<ServiceImpl>> {
        let removed = write(&self.by_realm).remove(&key)?;
        {
            let mut by_typed = write(&self.by_typed);
            if by_typed
                .get(&(removed.type_id, key))
                .is_some_and(|cur| cur.id == removed.id)
            {
                by_typed.remove(&(removed.type_id, key));
            }
        }
        Some(removed)
    }

    pub(crate) fn clear(&self) {
        write(&self.by_realm).clear();
        write(&self.by_typed).clear();
    }

    pub(crate) fn snapshot_keys(&self) -> Vec<(String, RealmId)> {
        let by_realm = read(&self.by_realm);
        by_realm
            .values()
            .map(|impl_| (impl_.name.clone(), impl_.isolate))
            .collect()
    }
}
