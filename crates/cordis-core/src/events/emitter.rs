use crate::context::Context;
use crate::error::CoreError;
use crate::fiber::{AbortSignal, Disposable};
use crate::lock::lock;
use futures_util::future::BoxFuture;
use serde::{Serialize, de::DeserializeOwned};
use std::any::{Any, TypeId};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use super::mode::{
    AsyncCascadeMode, AsyncMode, CascadeMode, EventKey, SupportsSyncListener, WaterfallMode,
};
use super::options::EventOptions;
use super::storage::{
    AsyncCallback, AsyncCascadeCallback, AsyncCascadeSignalCallback, AsyncHook, CascadeCallback,
    CascadeSignalCallback, EventEmitterInner, HookCallback, MapAsyncCallback, MapCallback,
    RawCallback, SyncCallback, SyncHook, TypedAsyncFn, TypedSyncFn, event_type_mismatch,
};

#[cfg(doc)]
use super::mode::SyncMode;

/// Typed event subscription and dispatch with automatic listener cleanup when a
/// component fiber unloads.
#[derive(Clone)]
pub struct EventEmitter {
    pub(super) ctx: Context,
    pub(super) inner: Arc<EventEmitterInner>,
}

impl EventEmitter {
    pub(crate) fn new(ctx: Context, inner: Arc<EventEmitterInner>) -> Self {
        Self {
            ctx: ctx.use_site(),
            inner,
        }
    }

    /// Creates a standalone [`EventEmitter`] scoped to `ctx` with a diagnostic label.
    pub fn standalone(ctx: &Context, label: impl Into<String>) -> Self {
        Self {
            ctx: ctx.use_site(),
            inner: Arc::new(EventEmitterInner::new(label)),
        }
    }

    /// Returns a view of this emitter bound to a different owner context (e.g. a child fiber).
    pub fn for_context(&self, ctx: &Context) -> Self {
        Self {
            ctx: ctx.use_site(),
            inner: Arc::clone(&self.inner),
        }
    }

    /// Returns whether any listeners are registered for `name`.
    pub fn has_hooks(&self, name: &str) -> bool {
        self.inner.has_hooks(name)
    }

    /// Returns whether an internal bucket exists for `name` (empty buckets are deleted on disposal).
    pub fn has_bucket(&self, name: &str) -> bool {
        self.inner.has_bucket(name)
    }

    /// Returns the number of registered listeners for `name`.
    pub fn listener_count(&self, name: &str) -> usize {
        self.inner.bucket_count(name)
    }

    /// Registers a synchronous typed event listener, removed automatically when
    /// the owner context's fiber unloads.
    ///
    /// Accepted for both [`SyncMode`] and [`AsyncMode`] events.
    pub fn on<E, F>(&self, listener: F, options: EventOptions) -> Result<Disposable, CoreError>
    where
        E: EventKey,
        E::Mode: SupportsSyncListener,
        F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static,
    {
        let typed_cb: TypedSyncFn<E::Payload, E::Output> = Arc::new(listener);
        let erased_src = Arc::clone(&typed_cb);
        let erased: SyncCallback = Arc::new(move |payload: &dyn Any| {
            let typed = payload
                .downcast_ref::<E::Payload>()
                .ok_or_else(|| event_type_mismatch::<E::Payload>(E::NAME, "payload"))?;
            let out = erased_src(typed)?;
            Ok(Box::new(out))
        });
        let hook = SyncHook {
            erased,
            typed: Arc::new(typed_cb),
            payload_type: TypeId::of::<E::Payload>(),
            output_type: TypeId::of::<E::Output>(),
        };
        self.inner
            .register_entry(&self.ctx, E::NAME, options, HookCallback::Sync(hook))
    }

    /// Registers an asynchronous typed event listener for an [`AsyncMode`] event.
    pub fn on_async<E, F>(
        &self,
        listener: F,
        options: EventOptions,
    ) -> Result<Disposable, CoreError>
    where
        E: EventKey<Mode = AsyncMode>,
        F: Fn(Arc<E::Payload>) -> BoxFuture<'static, Result<E::Output, CoreError>>
            + Send
            + Sync
            + 'static,
    {
        let typed_cb: TypedAsyncFn<E::Payload, E::Output> = Arc::new(listener);
        let erased_src = Arc::clone(&typed_cb);
        let erased: AsyncCallback = Arc::new(move |payload: Arc<dyn Any + Send + Sync>| {
            let typed = match payload.downcast::<E::Payload>() {
                Ok(v) => v,
                Err(_) => {
                    return Box::pin(async {
                        Err(event_type_mismatch::<E::Payload>(E::NAME, "payload"))
                    });
                }
            };
            let fut = erased_src(typed);
            Box::pin(async move {
                let out = fut.await?;
                Ok(Box::new(out) as Box<dyn Any + Send + Sync>)
            })
        });
        let hook = AsyncHook {
            erased,
            typed: Arc::new(typed_cb),
            payload_type: TypeId::of::<E::Payload>(),
            output_type: TypeId::of::<E::Output>(),
        };
        self.inner
            .register_entry(&self.ctx, E::NAME, options, HookCallback::Async(hook))
    }

    /// Registers a one-shot synchronous typed event listener that unregisters
    /// itself upon its first invocation (safe under recursion and concurrent dispatches).
    ///
    /// Accepted for both [`SyncMode`] and [`AsyncMode`] events.
    pub fn once<E, F>(&self, listener: F, options: EventOptions) -> Result<Disposable, CoreError>
    where
        E: EventKey,
        E::Mode: SupportsSyncListener,
        F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static,
    {
        let called = Arc::new(AtomicBool::new(false));
        let holder: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
        let called_clone = Arc::clone(&called);
        let holder_clone = Arc::clone(&holder);

        let dispose = self.on::<E, _>(
            move |payload| {
                if called_clone.swap(true, Ordering::SeqCst) {
                    return Err(CoreError::custom("__cordis_once_skip__"));
                }
                if let Some(d) = lock(&holder_clone).take() {
                    let _ = d.dispose_sync();
                }
                listener(payload)
            },
            options,
        )?;

        if called.load(Ordering::SeqCst) {
            let _ = dispose.dispose_sync();
        } else {
            *lock(&holder) = Some(dispose.clone());
        }
        Ok(dispose)
    }

    /// Registers a one-shot asynchronous typed event listener for an [`AsyncMode`] event.
    pub fn once_async<E, F>(
        &self,
        listener: F,
        options: EventOptions,
    ) -> Result<Disposable, CoreError>
    where
        E: EventKey<Mode = AsyncMode>,
        F: Fn(Arc<E::Payload>) -> BoxFuture<'static, Result<E::Output, CoreError>>
            + Send
            + Sync
            + 'static,
    {
        let called = Arc::new(AtomicBool::new(false));
        let holder: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
        let called_clone = Arc::clone(&called);
        let holder_clone = Arc::clone(&holder);
        let listener = Arc::new(listener);

        let dispose = self.on_async::<E, _>(
            move |payload| {
                if called_clone.swap(true, Ordering::SeqCst) {
                    return Box::pin(async { Err(CoreError::custom("__cordis_once_skip__")) });
                }
                if let Some(d) = lock(&holder_clone).take() {
                    let _ = d.dispose_sync();
                }
                listener(payload)
            },
            options,
        )?;

        if called.load(Ordering::SeqCst) {
            let _ = dispose.dispose_sync();
        } else {
            *lock(&holder) = Some(dispose.clone());
        }
        Ok(dispose)
    }

    /// Registers a synchronous cascade middleware listener for a [`CascadeMode`] event `E`.
    pub fn on_cascade<E, F>(
        &self,
        listener: F,
        options: EventOptions,
    ) -> Result<Disposable, CoreError>
    where
        E: EventKey<Mode = CascadeMode>,
        F: Fn(
                &E::Payload,
                &mut dyn FnMut() -> Result<E::Output, CoreError>,
            ) -> Result<E::Output, CoreError>
            + Send
            + Sync
            + 'static,
    {
        let cb: CascadeCallback = Arc::new(move |payload, next| {
            let typed = payload
                .downcast_ref::<E::Payload>()
                .ok_or_else(|| event_type_mismatch::<E::Payload>(E::NAME, "payload"))?;
            let mut typed_next = || -> Result<E::Output, CoreError> {
                let boxed = next()?;
                boxed
                    .downcast::<E::Output>()
                    .map(|b| *b)
                    .map_err(|_| event_type_mismatch::<E::Output>(E::NAME, "cascade output"))
            };
            let out = listener(typed, &mut typed_next)?;
            Ok(Box::new(out))
        });
        self.inner
            .register_entry(&self.ctx, E::NAME, options, HookCallback::Cascade(cb))
    }

    /// Registers a signal-aware synchronous cascade middleware listener for a [`CascadeMode`] event `E`.
    ///
    /// Composes seamlessly in the same middleware chain as listeners registered with
    /// [`EventEmitter::on_cascade`].
    pub fn on_cascade_with_signal<E, F>(
        &self,
        listener: F,
        options: EventOptions,
    ) -> Result<Disposable, CoreError>
    where
        E: EventKey<Mode = CascadeMode>,
        F: Fn(
                &E::Payload,
                Option<&AbortSignal>,
                &mut dyn FnMut() -> Result<E::Output, CoreError>,
            ) -> Result<E::Output, CoreError>
            + Send
            + Sync
            + 'static,
    {
        let cb: CascadeSignalCallback = Arc::new(move |payload, signal, next| {
            let typed = payload
                .downcast_ref::<E::Payload>()
                .ok_or_else(|| event_type_mismatch::<E::Payload>(E::NAME, "payload"))?;
            let mut typed_next = || -> Result<E::Output, CoreError> {
                let boxed = next()?;
                boxed
                    .downcast::<E::Output>()
                    .map(|b| *b)
                    .map_err(|_| event_type_mismatch::<E::Output>(E::NAME, "cascade output"))
            };
            let out = listener(typed, signal, &mut typed_next)?;
            Ok(Box::new(out))
        });
        self.inner.register_entry(
            &self.ctx,
            E::NAME,
            options,
            HookCallback::CascadeWithSignal(cb),
        )
    }

    /// Registers an asynchronous cascade middleware listener for an [`AsyncCascadeMode`] event `E`.
    pub fn on_cascade_async<E, F>(
        &self,
        listener: F,
        options: EventOptions,
    ) -> Result<Disposable, CoreError>
    where
        E: EventKey<Mode = AsyncCascadeMode>,
        F: Fn(
                Arc<E::Payload>,
                Arc<dyn Fn() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync>,
            ) -> BoxFuture<'static, Result<E::Output, CoreError>>
            + Send
            + Sync
            + 'static,
    {
        let cb: AsyncCascadeCallback = Arc::new(move |payload, next| {
            let typed = match payload.downcast::<E::Payload>() {
                Ok(v) => v,
                Err(_) => {
                    return Box::pin(async {
                        Err(event_type_mismatch::<E::Payload>(E::NAME, "payload"))
                    });
                }
            };
            let typed_next: Arc<
                dyn Fn() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync,
            > = Arc::new(move || {
                let fut = next();
                Box::pin(async move {
                    let boxed = fut.await?;
                    boxed
                        .downcast::<E::Output>()
                        .map(|b| *b)
                        .map_err(|_| event_type_mismatch::<E::Output>(E::NAME, "cascade output"))
                })
            });
            let fut = listener(typed, typed_next);
            Box::pin(async move {
                let out = fut.await?;
                Ok(Box::new(out) as Box<dyn Any + Send + Sync>)
            })
        });
        self.inner
            .register_entry(&self.ctx, E::NAME, options, HookCallback::CascadeAsync(cb))
    }

    /// Registers a signal-aware asynchronous cascade middleware listener for an
    /// [`AsyncCascadeMode`] event `E`.
    ///
    /// Composes seamlessly in the same middleware chain as listeners registered with
    /// [`EventEmitter::on_cascade_async`].
    pub fn on_cascade_async_with_signal<E, F>(
        &self,
        listener: F,
        options: EventOptions,
    ) -> Result<Disposable, CoreError>
    where
        E: EventKey<Mode = AsyncCascadeMode>,
        F: Fn(
                Arc<E::Payload>,
                Option<AbortSignal>,
                Arc<dyn Fn() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync>,
            ) -> BoxFuture<'static, Result<E::Output, CoreError>>
            + Send
            + Sync
            + 'static,
    {
        let cb: AsyncCascadeSignalCallback = Arc::new(move |payload, signal, next| {
            let typed = match payload.downcast::<E::Payload>() {
                Ok(v) => v,
                Err(_) => {
                    return Box::pin(async {
                        Err(event_type_mismatch::<E::Payload>(E::NAME, "payload"))
                    });
                }
            };
            let typed_next: Arc<
                dyn Fn() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync,
            > = Arc::new(move || {
                let fut = next();
                Box::pin(async move {
                    let boxed = fut.await?;
                    boxed
                        .downcast::<E::Output>()
                        .map(|b| *b)
                        .map_err(|_| event_type_mismatch::<E::Output>(E::NAME, "cascade output"))
                })
            });
            let fut = listener(typed, signal, typed_next);
            Box::pin(async move {
                let out = fut.await?;
                Ok(Box::new(out) as Box<dyn Any + Send + Sync>)
            })
        });
        self.inner.register_entry(
            &self.ctx,
            E::NAME,
            options,
            HookCallback::CascadeAsyncWithSignal(cb),
        )
    }

    /// Registers a `postcard` binary codec for `E` so typed emits lazily bridge to
    /// [`EventEmitter::on_raw`] subscribers and [`EventEmitter::emit_raw`] /
    /// [`EventEmitter::emit_raw_async`] decode once for typed listeners.
    pub fn register_codec<E>(&self)
    where
        E: EventKey,
        E::Payload: Serialize + DeserializeOwned,
    {
        self.inner.register_codec::<E>();
    }

    /// Returns whether a binary `postcard` codec has been registered for `name`.
    pub fn has_codec(&self, name: &str) -> bool {
        self.inner.has_codec(name)
    }

    /// Registers a raw `postcard` byte listener for topic `name`, removed automatically
    /// when the owner context's fiber unloads.
    pub fn on_raw<F>(
        &self,
        name: &str,
        listener: F,
        options: EventOptions,
    ) -> Result<Disposable, CoreError>
    where
        F: Fn(Arc<[u8]>) -> Result<(), CoreError> + Send + Sync + 'static,
    {
        let cb: RawCallback = Arc::new(listener);
        self.inner
            .register_entry(&self.ctx, name, options, HookCallback::Raw(cb))
    }

    /// Registers a synchronous owned-value transform stage for a [`WaterfallMode`] event `E`.
    pub fn on_map<E, F>(&self, mapper: F, options: EventOptions) -> Result<Disposable, CoreError>
    where
        E: EventKey<Mode = WaterfallMode>,
        F: Fn(E::Payload) -> Result<E::Payload, CoreError> + Send + Sync + 'static,
    {
        let cb: MapCallback = Arc::new(move |value: Box<dyn Any + Send + Sync>| {
            let typed = value
                .downcast::<E::Payload>()
                .map(|b| *b)
                .map_err(|_| event_type_mismatch::<E::Payload>(E::NAME, "waterfall payload"))?;
            let out = mapper(typed)?;
            Ok(Box::new(out) as Box<dyn Any + Send + Sync>)
        });
        self.inner
            .register_entry(&self.ctx, E::NAME, options, HookCallback::Map(cb))
    }

    /// Registers an asynchronous owned-value transform stage for a [`WaterfallMode`] event `E`.
    pub fn on_map_async<E, F>(
        &self,
        mapper: F,
        options: EventOptions,
    ) -> Result<Disposable, CoreError>
    where
        E: EventKey<Mode = WaterfallMode>,
        F: Fn(E::Payload) -> BoxFuture<'static, Result<E::Payload, CoreError>>
            + Send
            + Sync
            + 'static,
    {
        let cb: MapAsyncCallback = Arc::new(move |value: Box<dyn Any + Send + Sync>| {
            let typed = match value.downcast::<E::Payload>() {
                Ok(b) => *b,
                Err(_) => {
                    return Box::pin(async {
                        Err(event_type_mismatch::<E::Payload>(
                            E::NAME,
                            "waterfall payload",
                        ))
                    });
                }
            };
            let fut = mapper(typed);
            Box::pin(async move {
                let out = fut.await?;
                Ok(Box::new(out) as Box<dyn Any + Send + Sync>)
            })
        });
        self.inner
            .register_entry(&self.ctx, E::NAME, options, HookCallback::MapAsync(cb))
    }
}
