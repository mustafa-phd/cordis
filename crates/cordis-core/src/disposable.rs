//! Revertible effect disposal tree (`Disposable`, `EffectOutput`, `DisposerFn`, and `EffectMetadata`).

use crate::context::RootState;
use crate::diagnostics::{Place, Timestamp};
use crate::error::{CoreError, FiberError, FiberErrorCode};
use crate::fiber::FiberInner;
use crate::lock::lock;
use futures_util::FutureExt;
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context as TaskContext, Poll};

static NEXT_EFFECT_ID: AtomicU64 = AtomicU64::new(1);

/// Diagnostic metadata tree describing registered effects on a [`Fiber`](crate::Fiber).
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

pub(crate) struct EffectState {
    children: Vec<Arc<EffectEntry>>,
    disposer: Option<DisposerFn>,
    owner_fiber: Option<Weak<FiberInner>>,
}

pub(crate) struct EffectEntry {
    id: u64,
    label: Option<String>,
    place: Place,
    registered_at: Timestamp,
    has_async_subtree: bool,
    disposed: AtomicBool,
    state: Mutex<EffectState>,
}

impl EffectEntry {
    pub(crate) fn new(
        label: Option<String>,
        place: Place,
        registered_at: Timestamp,
        has_async_subtree: bool,
        children: Vec<Arc<EffectEntry>>,
        disposer: Option<DisposerFn>,
        owner_fiber: Option<Weak<FiberInner>>,
    ) -> Arc<Self> {
        let id = NEXT_EFFECT_ID.fetch_add(1, Ordering::Relaxed);
        Arc::new(Self {
            id,
            label,
            place,
            registered_at,
            has_async_subtree,
            disposed: AtomicBool::new(false),
            state: Mutex::new(EffectState {
                children,
                disposer,
                owner_fiber,
            }),
        })
    }

    #[inline]
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    #[inline]
    pub(crate) fn has_async_subtree(&self) -> bool {
        self.has_async_subtree
    }

    #[inline]
    pub(crate) fn detach_owner(&self) {
        let _ = lock(&self.state).owner_fiber.take();
    }

    #[inline]
    fn finalize_owner(id: u64, owner_fiber: Option<Weak<FiberInner>>) {
        if let Some(weak_fiber) = owner_fiber
            && let Some(inner) = weak_fiber.upgrade()
        {
            inner.remove_disposable(id);
        }
    }

    #[inline]
    fn run_sync_disposer_fn(disposer: Option<DisposerFn>) -> Result<(), CoreError> {
        if let Some(DisposerFn::Sync(f)) = disposer {
            match std::panic::catch_unwind(AssertUnwindSafe(f)) {
                Ok(res) => res,
                Err(payload) => Err(CoreError::from_panic(payload, "sync disposer")),
            }
        } else {
            Ok(())
        }
    }

    pub(crate) fn metadata(&self) -> EffectMetadata {
        let children = lock(&self.state)
            .children
            .iter()
            .map(|c| c.metadata())
            .collect();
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
        let mut stack: Vec<Arc<EffectEntry>> = Vec::new();
        {
            let state = lock(&self.state);
            if matches!(state.disposer.as_ref(), Some(DisposerFn::Async(_))) {
                return true;
            }
            for child in &state.children {
                if child.has_async_subtree && !child.disposed.load(Ordering::SeqCst) {
                    stack.push(Arc::clone(child));
                }
            }
        }
        while let Some(node) = stack.pop() {
            if node.disposed.load(Ordering::SeqCst) {
                continue;
            }
            let state = lock(&node.state);
            if matches!(state.disposer.as_ref(), Some(DisposerFn::Async(_))) {
                return true;
            }
            for child in &state.children {
                if child.has_async_subtree && !child.disposed.load(Ordering::SeqCst) {
                    stack.push(Arc::clone(child));
                }
            }
        }
        false
    }

    pub(crate) fn dispose_sync_only(&self) -> Result<(), CoreError> {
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

    pub(crate) fn dispose_sync_unchecked(&self) -> Result<(), CoreError> {
        struct DisposeFrame {
            id: u64,
            children: Vec<Arc<EffectEntry>>,
            disposer: Option<DisposerFn>,
            owner_fiber: Option<Weak<FiberInner>>,
        }

        if self.disposed.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let (mut root_children, root_disposer, root_owner) = {
            let mut state = lock(&self.state);
            (
                std::mem::take(&mut state.children),
                state.disposer.take(),
                state.owner_fiber.take(),
            )
        };
        let mut first_err: Option<CoreError> = None;

        if !root_children.is_empty() {
            let mut stack: Vec<DisposeFrame> = Vec::new();
            while let Some(child) = root_children.pop() {
                if child.disposed.swap(true, Ordering::SeqCst) {
                    continue;
                }
                let (child_children, child_disposer, child_owner) = {
                    let mut state = lock(&child.state);
                    (
                        std::mem::take(&mut state.children),
                        state.disposer.take(),
                        state.owner_fiber.take(),
                    )
                };
                if child_children.is_empty() {
                    if let Err(err) = Self::run_sync_disposer_fn(child_disposer)
                        && first_err.is_none()
                    {
                        first_err = Some(err);
                    }
                    Self::finalize_owner(child.id, child_owner);
                    continue;
                }
                stack.push(DisposeFrame {
                    id: child.id,
                    children: child_children,
                    disposer: child_disposer,
                    owner_fiber: child_owner,
                });

                while let Some(frame) = stack.last_mut() {
                    if let Some(next_child) = frame.children.pop() {
                        if next_child.disposed.swap(true, Ordering::SeqCst) {
                            continue;
                        }
                        let (next_children, next_disposer, next_owner) = {
                            let mut state = lock(&next_child.state);
                            (
                                std::mem::take(&mut state.children),
                                state.disposer.take(),
                                state.owner_fiber.take(),
                            )
                        };
                        if next_children.is_empty() {
                            if let Err(err) = Self::run_sync_disposer_fn(next_disposer)
                                && first_err.is_none()
                            {
                                first_err = Some(err);
                            }
                            Self::finalize_owner(next_child.id, next_owner);
                        } else {
                            stack.push(DisposeFrame {
                                id: next_child.id,
                                children: next_children,
                                disposer: next_disposer,
                                owner_fiber: next_owner,
                            });
                        }
                    } else if let Some(done) = stack.pop() {
                        if let Err(err) = Self::run_sync_disposer_fn(done.disposer)
                            && first_err.is_none()
                        {
                            first_err = Some(err);
                        }
                        Self::finalize_owner(done.id, done.owner_fiber);
                    }
                }
            }
        }

        if let Err(err) = Self::run_sync_disposer_fn(root_disposer)
            && first_err.is_none()
        {
            first_err = Some(err);
        }
        Self::finalize_owner(self.id, root_owner);
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    pub(crate) fn dispose_async(self: Arc<Self>) -> BoxFuture<'static, Result<(), CoreError>> {
        Box::pin(async move {
            if self.disposed.swap(true, Ordering::SeqCst) {
                return Ok(());
            }
            let (children, disposer, owner_fiber) = {
                let mut state = lock(&self.state);
                (
                    std::mem::take(&mut state.children),
                    state.disposer.take(),
                    state.owner_fiber.take(),
                )
            };
            let mut first_err: Option<CoreError> = None;
            // Dispose children in reverse registration order (LIFO).
            for child in children.into_iter().rev() {
                if let Err(err) = child.dispose_async().await
                    && first_err.is_none()
                {
                    first_err = Some(err);
                }
            }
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
            Self::finalize_owner(self.id, owner_fiber);
            match first_err {
                Some(err) => Err(err),
                None => Ok(()),
            }
        })
    }
}

/// Handle to a registered effect on a [`Fiber`](crate::Fiber) that can revert the effect
/// synchronously or asynchronously.
#[derive(Clone)]
pub struct Disposable {
    entry: Arc<EffectEntry>,
    root: Arc<RootState>,
}

impl Disposable {
    pub(crate) fn from_parts(entry: Arc<EffectEntry>, root: Arc<RootState>) -> Self {
        Self { entry, root }
    }

    #[inline]
    pub(crate) fn entry(&self) -> &Arc<EffectEntry> {
        &self.entry
    }

    #[inline]
    pub(crate) fn into_entry(self) -> Arc<EffectEntry> {
        self.entry
    }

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

    #[doc(hidden)]
    pub fn is_disposed(&self) -> bool {
        self.entry.disposed.load(Ordering::SeqCst)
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
