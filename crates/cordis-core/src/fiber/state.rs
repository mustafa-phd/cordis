use crate::component::{ComponentRuntime, Inject};
use crate::context::{BaseContextScope, Context, RealmId, RootState};
use crate::error::CoreError;
use crate::events::EventEmitterInner;
use crate::reflect::{AdmissionCache, LocalAdmission, ServiceImpl};
use crate::scheduler::OneshotSender;
use serde::{Deserialize, Serialize};
use std::any::Any;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, OnceLock, RwLock};
use std::task::Waker;

use super::abort::AbortSignal;
use super::disposable::{Disposable, EffectEntry};
use super::options::FiberOptions;

/// Lifecycle state of a [`Fiber`].
///
/// Mirrors the 7-state machine in `packages/core/src/fiber.ts:L54-L69`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FiberState {
    /// Waiting for required services in `inject` to become ready.
    Pending,
    /// Executing the component and its initialization effect.
    Loading,
    /// Loaded and providing its services.
    Active,
    /// Failed during loading or updating.
    Failed,
    /// Permanently disposed.
    Disposed,
    /// Waiting for dependent fibers and active tasks, and then reverting registered effects.
    Unloading,
    /// Applying a configuration update while continuing to provide its services.
    Updating,
}

/// Snapshot of a fiber's lifecycle state and associated diagnostic data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FiberSnapshot {
    Pending { missing: Vec<String> },
    Loading,
    Active,
    Failed { reason: String },
    Disposed,
    Unloading,
    Updating,
}

impl FiberSnapshot {
    pub fn state(&self) -> FiberState {
        match self {
            Self::Pending { .. } => FiberState::Pending,
            Self::Loading => FiberState::Loading,
            Self::Active => FiberState::Active,
            Self::Failed { .. } => FiberState::Failed,
            Self::Disposed => FiberState::Disposed,
            Self::Unloading => FiberState::Unloading,
            Self::Updating => FiberState::Updating,
        }
    }
}

#[derive(Clone)]
pub(super) enum ValidationState {
    Pending {
        raw: Arc<dyn Any + Send + Sync>,
        generation: u64,
    },
    Fulfilled {
        raw: Arc<dyn Any + Send + Sync>,
        value: Arc<dyn Any + Send + Sync>,
    },
    Rejected {
        raw: Arc<dyn Any + Send + Sync>,
        reason: CoreError,
    },
}

impl ValidationState {
    pub(super) fn raw(&self) -> Arc<dyn Any + Send + Sync> {
        match self {
            Self::Pending { raw, .. }
            | Self::Fulfilled { raw, .. }
            | Self::Rejected { raw, .. } => Arc::clone(raw),
        }
    }
}

pub(super) struct PendingUpdate {
    pub(super) id: u64,
    pub(super) validation: ValidationState,
    pub(super) tx: Option<OneshotSender<Result<(), CoreError>>>,
}

pub(super) struct FiberData {
    pub(super) disposed: bool,
    pub(super) state: FiberState,
    pub(super) has_inertia: bool,
    pub(super) inertia_waiters: Vec<Waker>,
    pub(super) failure: Option<CoreError>,
    pub(super) epoch: u64,
    pub(super) generation: u64,
    pub(super) runtime: Option<Arc<ComponentRuntime>>,

    // Configuration & updates
    pub(super) validation: ValidationState,
    pub(super) validation_gen: u64,
    pub(super) pending_updates: Vec<PendingUpdate>,
    pub(super) config_waker: Option<Waker>,

    // Injected services
    pub(super) inject: Inject,
    pub(super) staged: HashMap<String, Arc<ServiceImpl>>,
    pub(super) committed: Option<HashMap<String, Arc<ServiceImpl>>>,

    // Provided services indexed by (name, RealmId) for O(1) lookup
    pub(super) provisions: HashMap<String, HashMap<RealmId, Vec<Arc<ServiceImpl>>>>,
    pub(super) release_waiters: Vec<Waker>,

    // Effects, tasks & abort controller
    pub(super) disposables: BTreeMap<u64, Arc<EffectEntry>>,
    pub(super) signal: Option<AbortSignal>,
    pub(super) active_tasks: usize,
    pub(super) task_waiters: Vec<Waker>,

    // Contexts & disposal hook
    pub(super) ctx: Option<Context>,
    pub(super) root_ctx: Option<Context>,
    pub(super) parent_disposer: Option<Disposable>,
}

pub(crate) struct FiberInner {
    pub(super) id: u64,
    pub(super) root: Arc<RootState>,
    pub(super) events: Arc<EventEmitterInner>,
    pub(super) options: FiberOptions,
    pub(super) use_root_deadlines: bool,
    pub(super) base_scope: OnceLock<BaseContextScope>,
    pub(super) parent: OnceLock<Context>,
    pub(super) local_admission: RwLock<LocalAdmission>,
    pub(super) admission_cache: RwLock<AdmissionCache>,
    pub(super) data: RwLock<FiberData>,
}

/// Represents an instantiation of a component, managing its 7-state lifecycle,
/// dependency tracking, effects, configuration updates, abort signal, and active tasks.
#[derive(Clone)]
pub struct Fiber {
    pub(super) inner: Arc<FiberInner>,
}
