use crate::context::{Context, RootState};
use crate::diagnostics::{Place, Timestamp};
use crate::error::{CoreError, FiberError, FiberErrorCode};
use crate::lock::{lock, read, write};
use futures_util::FutureExt;
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context as TaskContext, Poll};

use super::state::{Fiber, FiberInner};

static NEXT_EFFECT_ID: AtomicU64 = AtomicU64::new(1);

/// Diagnostic metadata tree describing registered effects on a [`Fiber`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectMetadata {
    pub label: Option<String>,
    pub children: Vec<EffectMetadata>,
    /// Source call-site location (`file:line:col`) where this effect was registered.
    #[serde(default)]
    pub place: Option<String>,
    /// Timestamp when this effect was registered.
    #[serde(default)]
    pub registered_at: Option<Timestamp>,
}

/// Disposer callback invoked during effect teardown.
pub enum DisposerFn {
    Sync(Box<dyn FnOnce() -> Result<(), CoreError> + Send>),
    Async(Box<dyn FnOnce() -> BoxFuture<'static, Result<(), CoreError>> + Send>),
}

/// Output returned by a component or `fiber.effect(...)` setup closure.
#[derive(Default)]
pub enum EffectOutput {
    /// No teardown work required.
    #[default]
    None,
    /// A single synchronous or asynchronous disposer.
    Disposer(DisposerFn),
    /// A sequence of child [`Disposable`] handles whose ownership is collected by this effect.
    Children(Vec<Disposable>),
}

impl EffectOutput {
    /// Creates a synchronous disposer effect output.
    pub fn sync<F>(f: F) -> Self
    where
        F: FnOnce() -> Result<(), CoreError> + Send + 'static,
    {
        Self::Disposer(DisposerFn::Sync(Box::new(f)))
    }

    /// Creates an asynchronous disposer effect output.
    pub fn async_disposer<F>(f: F) -> Self
    where
        F: FnOnce() -> BoxFuture<'static, Result<(), CoreError>> + Send + 'static,
    {
        Self::Disposer(DisposerFn::Async(Box::new(f)))
    }

    /// Creates a composite effect output from a list of child [`Disposable`] handles.
    pub fn children(disposables: Vec<Disposable>) -> Self {
        Self::Children(disposables)
    }
}

impl From<()> for EffectOutput {
    fn from(_: ()) -> Self {
        Self::None
    }
}

impl From<Disposable> for EffectOutput {
    fn from(d: Disposable) -> Self {
        Self::Children(vec![d])
    }
}

impl From<Vec<Disposable>> for EffectOutput {
    fn from(ds: Vec<Disposable>) -> Self {
        Self::Children(ds)
    }
}

pub(super) struct EffectEntry {
    pub(super) id: u64,
    label: Option<String>,
    place: Place,
    registered_at: Timestamp,
    has_async_subtree: bool,
    children: Mutex<Vec<Arc<EffectEntry>>>,
    disposer: Mutex<Option<DisposerFn>>,
    pub(super) disposed: AtomicBool,
    on_finalize: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl EffectEntry {
    fn metadata(&self) -> EffectMetadata {
        let children = lock(&self.children).iter().map(|c| c.metadata()).collect();
        EffectMetadata {
            label: self.label.clone(),
            children,
            place: Some(self.place.to_string()),
            registered_at: Some(self.registered_at),
        }
    }

    fn has_async_disposer(&self) -> bool {
        if !self.has_async_subtree || self.disposed.load(Ordering::SeqCst) {
            return false;
        }
        if matches!(lock(&self.disposer).as_ref(), Some(DisposerFn::Async(_))) {
            return true;
        }
        let mut stack: Vec<Arc<EffectEntry>> = Vec::new();
        {
            let children = lock(&self.children);
            for child in children.iter() {
                if child.has_async_subtree && !child.disposed.load(Ordering::SeqCst) {
                    stack.push(Arc::clone(child));
                }
            }
        }
        while let Some(node) = stack.pop() {
            if node.disposed.load(Ordering::SeqCst) {
                continue;
            }
            if matches!(lock(&node.disposer).as_ref(), Some(DisposerFn::Async(_))) {
                return true;
            }
            let children = lock(&node.children);
            for child in children.iter() {
                if child.has_async_subtree && !child.disposed.load(Ordering::SeqCst) {
                    stack.push(Arc::clone(child));
                }
            }
        }
        false
    }

    fn run_sync_disposer(&self) -> Result<(), CoreError> {
        let disposer = lock(&self.disposer).take();
        if let Some(DisposerFn::Sync(f)) = disposer {
            match std::panic::catch_unwind(AssertUnwindSafe(f)) {
                Ok(res) => res,
                Err(payload) => Err(CoreError::from_panic(payload, "sync disposer")),
            }
        } else {
            Ok(())
        }
    }

    fn dispose_sync_only(&self) -> Result<(), CoreError> {
        if self.disposed.load(Ordering::SeqCst) {
            return Ok(());
        }
        if self.has_async_disposer() {
            return Err(CoreError::Fiber(FiberError::new(
                FiberErrorCode::AsyncDisposalRequired,
            )));
        }
        self.dispose_sync_unchecked()
    }

    fn dispose_sync_unchecked(&self) -> Result<(), CoreError> {
        struct DisposeFrame {
            entry: Arc<EffectEntry>,
            children: Vec<Arc<EffectEntry>>,
            finalize: Option<Box<dyn FnOnce() + Send>>,
        }

        if self.disposed.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let root_finalize = lock(&self.on_finalize).take();
        let mut root_children: Vec<Arc<EffectEntry>> = std::mem::take(&mut *lock(&self.children));
        let mut first_err: Option<CoreError> = None;

        if !root_children.is_empty() {
            let mut stack: Vec<DisposeFrame> = Vec::new();
            while let Some(child) = root_children.pop() {
                if child.disposed.swap(true, Ordering::SeqCst) {
                    continue;
                }
                let child_finalize = lock(&child.on_finalize).take();
                let child_children: Vec<Arc<EffectEntry>> =
                    std::mem::take(&mut *lock(&child.children));
                if child_children.is_empty() {
                    if let Err(err) = child.run_sync_disposer()
                        && first_err.is_none()
                    {
                        first_err = Some(err);
                    }
                    if let Some(fin) = child_finalize {
                        fin();
                    }
                    continue;
                }
                stack.push(DisposeFrame {
                    entry: child,
                    children: child_children,
                    finalize: child_finalize,
                });

                while let Some(frame) = stack.last_mut() {
                    if let Some(next_child) = frame.children.pop() {
                        if next_child.disposed.swap(true, Ordering::SeqCst) {
                            continue;
                        }
                        let next_finalize = lock(&next_child.on_finalize).take();
                        let next_children: Vec<Arc<EffectEntry>> =
                            std::mem::take(&mut *lock(&next_child.children));
                        if next_children.is_empty() {
                            if let Err(err) = next_child.run_sync_disposer()
                                && first_err.is_none()
                            {
                                first_err = Some(err);
                            }
                            if let Some(fin) = next_finalize {
                                fin();
                            }
                        } else {
                            stack.push(DisposeFrame {
                                entry: next_child,
                                children: next_children,
                                finalize: next_finalize,
                            });
                        }
                    } else if let Some(done) = stack.pop() {
                        if let Err(err) = done.entry.run_sync_disposer()
                            && first_err.is_none()
                        {
                            first_err = Some(err);
                        }
                        if let Some(fin) = done.finalize {
                            fin();
                        }
                    }
                }
            }
        }

        if let Err(err) = self.run_sync_disposer()
            && first_err.is_none()
        {
            first_err = Some(err);
        }
        if let Some(fin) = root_finalize {
            fin();
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    pub(super) fn dispose_async(self: Arc<Self>) -> BoxFuture<'static, Result<(), CoreError>> {
        Box::pin(async move {
            if self.disposed.swap(true, Ordering::SeqCst) {
                return Ok(());
            }
            let finalize = lock(&self.on_finalize).take();
            let children: Vec<Arc<EffectEntry>> = std::mem::take(&mut *lock(&self.children));
            let mut first_err: Option<CoreError> = None;
            // Dispose children in reverse registration order (LIFO).
            for child in children.into_iter().rev() {
                if let Err(err) = child.dispose_async().await
                    && first_err.is_none()
                {
                    first_err = Some(err);
                }
            }
            let disposer = lock(&self.disposer).take();
            if let Some(d) = disposer {
                let res = match d {
                    DisposerFn::Sync(f) => match std::panic::catch_unwind(AssertUnwindSafe(f)) {
                        Ok(res) => res,
                        Err(payload) => Err(CoreError::from_panic(payload, "sync disposer")),
                    },
                    DisposerFn::Async(f) => match std::panic::catch_unwind(AssertUnwindSafe(f)) {
                        Ok(fut) => match AssertUnwindSafe(fut).catch_unwind().await {
                            Ok(res) => res,
                            Err(payload) => Err(CoreError::from_panic(payload, "async disposer")),
                        },
                        Err(payload) => Err(CoreError::from_panic(payload, "async disposer")),
                    },
                };
                if let Err(err) = res
                    && first_err.is_none()
                {
                    first_err = Some(err);
                }
            }
            if let Some(fin) = finalize {
                fin();
            }
            match first_err {
                Some(err) => Err(err),
                None => Ok(()),
            }
        })
    }
}

/// Handle to a registered effect on a [`Fiber`] that can revert the effect
/// synchronously or asynchronously.
#[derive(Clone)]
pub struct Disposable {
    pub(super) entry: Arc<EffectEntry>,
    root: Arc<RootState>,
}

impl Disposable {
    /// Returns the unique effect ID.
    pub fn id(&self) -> u64 {
        self.entry.id
    }

    /// Reverts a synchronous effect immediately.
    ///
    /// Returns [`FiberErrorCode::AsyncDisposalRequired`] without mutating the
    /// effect's disposed state if this effect or any undisposed child effect has
    /// an asynchronous disposer, allowing a subsequent [`Disposable::dispose`]
    /// call to perform full teardown.
    pub fn dispose_sync(&self) -> Result<(), CoreError> {
        self.entry.dispose_sync_only()
    }

    /// Reverts the effect asynchronously, driving the root scheduler until complete.
    pub fn dispose(&self) -> DisposeEffectFuture {
        DisposeEffectFuture {
            fut: Arc::clone(&self.entry).dispose_async(),
            root: Arc::clone(&self.root),
        }
    }
}

impl std::fmt::Debug for Disposable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Disposable")
            .field("id", &self.entry.id)
            .field("label", &self.entry.label)
            .finish()
    }
}

/// Future returned by [`Disposable::dispose`].
pub struct DisposeEffectFuture {
    fut: BoxFuture<'static, Result<(), CoreError>>,
    root: Arc<RootState>,
}

impl Future for DisposeEffectFuture {
    type Output = Result<(), CoreError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        self.root.scheduler.poll_pending(cx);
        let res = self.fut.as_mut().poll(cx);
        self.root.scheduler.poll_pending(cx);
        res
    }
}

impl Fiber {
    /// Registers a revertible effect on this fiber.
    #[track_caller]
    pub fn effect<F>(&self, setup: F, label: Option<&str>) -> Result<Disposable, CoreError>
    where
        F: FnOnce() -> Result<EffectOutput, CoreError>,
    {
        self.assert_running()?;
        let output = match std::panic::catch_unwind(AssertUnwindSafe(setup)) {
            Ok(res) => res?,
            Err(payload) => return Err(CoreError::from_panic(payload, "effect setup")),
        };
        Ok(self.register_effect_output(output, label.map(str::to_owned)))
    }

    /// Registers a revertible effect on this fiber after validating that `ctx` matches
    /// the fiber's current activation generation.
    #[track_caller]
    pub fn effect_in_context<F>(
        &self,
        ctx: &Context,
        setup: F,
        label: Option<&str>,
    ) -> Result<Disposable, CoreError>
    where
        F: FnOnce() -> Result<EffectOutput, CoreError>,
    {
        self.assert_running_generation(ctx.generation())?;
        let output = match std::panic::catch_unwind(AssertUnwindSafe(setup)) {
            Ok(res) => res?,
            Err(payload) => return Err(CoreError::from_panic(payload, "effect setup")),
        };
        Ok(self.register_effect_output(output, label.map(str::to_owned)))
    }

    #[track_caller]
    pub(super) fn register_effect_output(
        &self,
        output: EffectOutput,
        label: Option<String>,
    ) -> Disposable {
        let place = Place::caller();
        let registered_at = Timestamp::now();
        let (disposer, children, child_ids, has_async_subtree) = match output {
            EffectOutput::None => (None, Vec::new(), Vec::new(), false),
            EffectOutput::Disposer(d) => {
                let is_async = matches!(d, DisposerFn::Async(_));
                (Some(d), Vec::new(), Vec::new(), is_async)
            }
            EffectOutput::Children(list) => {
                let mut entries = Vec::with_capacity(list.len());
                let mut ids = Vec::with_capacity(list.len());
                let mut has_async = false;
                for d in list {
                    has_async |= d.entry.has_async_subtree;
                    ids.push(d.entry.id);
                    entries.push(d.entry);
                }
                (None, entries, ids, has_async)
            }
        };

        let id = NEXT_EFFECT_ID.fetch_add(1, Ordering::Relaxed);
        let weak_fiber: Weak<FiberInner> = Arc::downgrade(&self.inner);
        let entry = Arc::new(EffectEntry {
            id,
            label,
            place,
            registered_at,
            has_async_subtree,
            children: Mutex::new(children),
            disposer: Mutex::new(disposer),
            disposed: AtomicBool::new(false),
            on_finalize: Mutex::new(Some(Box::new(move || {
                if let Some(inner) = weak_fiber.upgrade() {
                    write(&inner.data).disposables.remove(&id);
                }
            }))),
        });

        {
            let mut data = write(&self.inner.data);
            for child_id in child_ids {
                data.disposables.remove(&child_id);
            }
            data.disposables.insert(id, Arc::clone(&entry));
        }

        Disposable {
            entry,
            root: Arc::clone(&self.inner.root),
        }
    }

    /// Detaches an effect disposer from this fiber's automatic disposal.
    pub fn leak(&self, disposable: &Disposable) {
        write(&self.inner.data)
            .disposables
            .remove(&disposable.entry.id);
        let _ = lock(&disposable.entry.on_finalize).take();
    }

    /// Returns diagnostic [`EffectMetadata`] trees for all effects currently registered on this fiber.
    pub fn get_effects(&self) -> Vec<EffectMetadata> {
        let entries: Vec<Arc<EffectEntry>> = read(&self.inner.data)
            .disposables
            .values()
            .cloned()
            .collect();
        entries.iter().map(|e| e.metadata()).collect()
    }
}
