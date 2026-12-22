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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectMetadata {
    pub label: Option<String>,
    pub children: Vec<EffectMetadata>,
    #[serde(default)]
    pub place: Option<String>,
    #[serde(default)]
    pub registered_at: Option<Timestamp>,
}

pub enum DisposerFn {
    Sync(Box<dyn FnOnce() -> Result<(), CoreError> + Send>),
    Async(Box<dyn FnOnce() -> BoxFuture<'static, Result<(), CoreError>> + Send>),
}

#[derive(Default)]
pub enum EffectOutput {
    #[default]
    None,
    Disposer(DisposerFn),
    Children(Vec<Disposable>),
}

impl EffectOutput {
    pub fn sync<F: FnOnce() -> Result<(), CoreError> + Send + 'static>(f: F) -> Self {
        Self::Disposer(DisposerFn::Sync(Box::new(f)))
    }

    pub fn async_disposer<
        F: FnOnce() -> BoxFuture<'static, Result<(), CoreError>> + Send + 'static,
    >(
        f: F,
    ) -> Self {
        Self::Disposer(DisposerFn::Async(Box::new(f)))
    }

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

type TakenState = (
    Vec<Arc<EffectEntry>>,
    Option<DisposerFn>,
    Option<Weak<FiberInner>>,
);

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
        Arc::new(Self {
            id: NEXT_EFFECT_ID.fetch_add(1, Ordering::Relaxed),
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

    fn take_state(&self) -> TakenState {
        let mut s = lock(&self.state);
        (
            std::mem::take(&mut s.children),
            s.disposer.take(),
            s.owner_fiber.take(),
        )
    }

    #[inline]
    fn finalize_owner(id: u64, owner_fiber: Option<Weak<FiberInner>>) {
        if let Some(inner) = owner_fiber.and_then(|w| w.upgrade()) {
            inner.remove_disposable(id);
        }
    }

    #[inline]
    fn run_sync_disposer_fn(disposer: Option<DisposerFn>) -> Result<(), CoreError> {
        if let Some(DisposerFn::Sync(f)) = disposer {
            match std::panic::catch_unwind(AssertUnwindSafe(f)) {
                Ok(res) => res,
                Err(p) => Err(CoreError::from_panic(p, "sync disposer")),
            }
        } else {
            Ok(())
        }
    }

    pub(crate) fn metadata(&self) -> EffectMetadata {
        EffectMetadata {
            label: self.label.clone(),
            children: lock(&self.state)
                .children
                .iter()
                .map(|c| c.metadata())
                .collect(),
            place: Some(self.place.to_string()),
            registered_at: Some(self.registered_at),
        }
    }

    fn has_async_disposer(&self) -> bool {
        if !self.has_async_subtree || self.disposed.load(Ordering::SeqCst) {
            return false;
        }
        let mut stack = Vec::new();
        let inspect = |entry: &EffectEntry, stack: &mut Vec<Arc<EffectEntry>>| -> bool {
            let state = lock(&entry.state);
            if matches!(state.disposer, Some(DisposerFn::Async(_))) {
                return true;
            }
            for child in &state.children {
                if child.has_async_subtree && !child.disposed.load(Ordering::SeqCst) {
                    stack.push(Arc::clone(child));
                }
            }
            false
        };
        if inspect(self, &mut stack) {
            return true;
        }
        while let Some(node) = stack.pop() {
            if !node.disposed.load(Ordering::SeqCst) && inspect(&node, &mut stack) {
                return true;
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
        struct Frame {
            id: u64,
            children: Vec<Arc<EffectEntry>>,
            disposer: Option<DisposerFn>,
            owner_fiber: Option<Weak<FiberInner>>,
        }
        if self.disposed.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let (children, disposer, owner_fiber) = self.take_state();
        let mut stack = vec![Frame {
            id: self.id,
            children,
            disposer,
            owner_fiber,
        }];
        let mut first_err: Option<CoreError> = None;

        while let Some(frame) = stack.last_mut() {
            if let Some(child) = frame.children.pop() {
                if child.disposed.swap(true, Ordering::SeqCst) {
                    continue;
                }
                let (children, disposer, owner_fiber) = child.take_state();
                if children.is_empty() {
                    if let Err(err) = Self::run_sync_disposer_fn(disposer)
                        && first_err.is_none()
                    {
                        first_err = Some(err);
                    }
                    Self::finalize_owner(child.id, owner_fiber);
                } else {
                    stack.push(Frame {
                        id: child.id,
                        children,
                        disposer,
                        owner_fiber,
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
        first_err.map_or(Ok(()), Err)
    }

    pub(crate) fn dispose_async(self: Arc<Self>) -> BoxFuture<'static, Result<(), CoreError>> {
        Box::pin(async move {
            if self.disposed.swap(true, Ordering::SeqCst) {
                return Ok(());
            }
            let (children, disposer, owner_fiber) = self.take_state();
            let mut first_err: Option<CoreError> = None;
            for child in children.into_iter().rev() {
                if let Err(err) = child.dispose_async().await
                    && first_err.is_none()
                {
                    first_err = Some(err);
                }
            }
            if let Some(d) = disposer {
                let res = match d {
                    DisposerFn::Sync(_) => Self::run_sync_disposer_fn(Some(d)),
                    DisposerFn::Async(f) => match std::panic::catch_unwind(AssertUnwindSafe(f)) {
                        Ok(fut) => AssertUnwindSafe(fut)
                            .catch_unwind()
                            .await
                            .unwrap_or_else(|p| Err(CoreError::from_panic(p, "async disposer"))),
                        Err(p) => Err(CoreError::from_panic(p, "async disposer")),
                    },
                };
                if let Err(err) = res
                    && first_err.is_none()
                {
                    first_err = Some(err);
                }
            }
            Self::finalize_owner(self.id, owner_fiber);
            first_err.map_or(Ok(()), Err)
        })
    }
}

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

    pub fn id(&self) -> u64 {
        self.entry.id
    }

    pub fn dispose_sync(&self) -> Result<(), CoreError> {
        self.entry.dispose_sync_only()
    }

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
