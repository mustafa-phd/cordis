use crate::context::{Context, ContextFilter};
use crate::error::CoreError;
use crate::fiber::AbortSignal;
use crate::lock::lock;
use futures_util::FutureExt;
use futures_util::future::BoxFuture;
use std::any::Any;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use super::emitter::EventEmitter;
use super::mode::{AsyncCascadeMode, CascadeMode, EventKey};
use super::options::CascadeOptions;
use super::storage::{
    AsyncCascadeNext, HookCallback, HookEntry, event_type_mismatch, hook_matches,
    incompatible_listener_message,
};

impl EventEmitter {
    /// Dispatches a [`CascadeMode`] synchronous cascade middleware chain.
    /// Listeners wrap the remaining chain outermost-first; calling `next()` more
    /// than once in the same listener returns an error.
    pub fn cascade<E, F>(&self, payload: &E::Payload, inner: F) -> Result<E::Output, CoreError>
    where
        E: EventKey<Mode = CascadeMode>,
        F: FnOnce() -> Result<E::Output, CoreError>,
    {
        self.cascade_filtered_with_signal::<E, F>(
            None,
            None,
            payload,
            CascadeOptions::default(),
            inner,
        )
    }

    /// Dispatches a [`CascadeMode`] synchronous cascade middleware chain with [`CascadeOptions`].
    pub fn cascade_with_signal<E, F>(
        &self,
        payload: &E::Payload,
        options: CascadeOptions,
        inner: F,
    ) -> Result<E::Output, CoreError>
    where
        E: EventKey<Mode = CascadeMode>,
        F: FnOnce() -> Result<E::Output, CoreError>,
    {
        self.cascade_filtered_with_signal::<E, F>(None, None, payload, options, inner)
    }

    /// Dispatches a [`CascadeMode`] synchronous cascade middleware chain with optional filtering.
    pub fn cascade_filtered<E, F>(
        &self,
        source: Option<&Context>,
        filter: Option<&dyn Fn(&Context) -> bool>,
        payload: &E::Payload,
        inner: F,
    ) -> Result<E::Output, CoreError>
    where
        E: EventKey<Mode = CascadeMode>,
        F: FnOnce() -> Result<E::Output, CoreError>,
    {
        self.cascade_filtered_with_signal::<E, F>(
            source,
            filter,
            payload,
            CascadeOptions::default(),
            inner,
        )
    }

    /// Dispatches a [`CascadeMode`] synchronous cascade middleware chain with optional
    /// filtering and [`CascadeOptions`].
    pub fn cascade_filtered_with_signal<E, F>(
        &self,
        source: Option<&Context>,
        filter: Option<&dyn Fn(&Context) -> bool>,
        payload: &E::Payload,
        options: CascadeOptions,
        inner: F,
    ) -> Result<E::Output, CoreError>
    where
        E: EventKey<Mode = CascadeMode>,
        F: FnOnce() -> Result<E::Output, CoreError>,
    {
        let signal = options.signal.as_ref();
        if signal.is_some_and(AbortSignal::is_aborted) {
            return Err(CoreError::Aborted);
        }
        let Some(snap) = self.inner.snapshot_hooks(E::NAME) else {
            return inner();
        };
        let hooks = snap.entries;
        if hooks.is_empty() {
            return inner();
        }
        let source_filter = source.and_then(|ctx| ctx.filter_predicate());
        let mut inner_opt = Some(inner);
        let boxed = dispatch_cascade_sync(
            E::NAME,
            &hooks,
            0,
            source_filter,
            filter,
            payload,
            signal,
            &mut || {
                let f = inner_opt
                    .take()
                    .ok_or_else(|| CoreError::custom("next() called multiple times"))?;
                let out = f()?;
                Ok(Box::new(out) as Box<dyn Any + Send + Sync>)
            },
        )?;
        boxed
            .downcast::<E::Output>()
            .map(|b| *b)
            .map_err(|_| event_type_mismatch::<E::Output>(E::NAME, "cascade output"))
    }

    /// Dispatches an [`AsyncCascadeMode`] asynchronous cascade middleware chain.
    pub async fn cascade_async<E, F>(
        &self,
        payload: Arc<E::Payload>,
        inner: F,
    ) -> Result<E::Output, CoreError>
    where
        E: EventKey<Mode = AsyncCascadeMode>,
        F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static,
    {
        self.cascade_async_filtered_with_signal::<E, F>(
            None,
            None,
            payload,
            CascadeOptions::default(),
            inner,
        )
        .await
    }

    /// Dispatches an [`AsyncCascadeMode`] asynchronous cascade middleware chain with
    /// [`CascadeOptions`].
    pub async fn cascade_async_with_signal<E, F>(
        &self,
        payload: Arc<E::Payload>,
        options: CascadeOptions,
        inner: F,
    ) -> Result<E::Output, CoreError>
    where
        E: EventKey<Mode = AsyncCascadeMode>,
        F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static,
    {
        self.cascade_async_filtered_with_signal::<E, F>(None, None, payload, options, inner)
            .await
    }

    /// Dispatches an [`AsyncCascadeMode`] asynchronous cascade middleware chain with optional filtering.
    pub async fn cascade_async_filtered<E, F>(
        &self,
        source: Option<&Context>,
        filter: Option<&(dyn Fn(&Context) -> bool + Sync)>,
        payload: Arc<E::Payload>,
        inner: F,
    ) -> Result<E::Output, CoreError>
    where
        E: EventKey<Mode = AsyncCascadeMode>,
        F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static,
    {
        self.cascade_async_filtered_with_signal::<E, F>(
            source,
            filter,
            payload,
            CascadeOptions::default(),
            inner,
        )
        .await
    }

    /// Dispatches an [`AsyncCascadeMode`] asynchronous cascade middleware chain with optional
    /// filtering and [`CascadeOptions`].
    pub async fn cascade_async_filtered_with_signal<E, F>(
        &self,
        source: Option<&Context>,
        filter: Option<&(dyn Fn(&Context) -> bool + Sync)>,
        payload: Arc<E::Payload>,
        options: CascadeOptions,
        inner: F,
    ) -> Result<E::Output, CoreError>
    where
        E: EventKey<Mode = AsyncCascadeMode>,
        F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static,
    {
        let signal = options.signal;
        if signal.as_ref().is_some_and(AbortSignal::is_aborted) {
            return Err(CoreError::Aborted);
        }
        let Some(snap) = self.inner.snapshot_hooks(E::NAME) else {
            return inner().await;
        };
        let hooks = snap.entries;
        if hooks.is_empty() {
            return inner().await;
        }
        let source_filter = source.and_then(|ctx| ctx.filter_predicate()).cloned();
        let (hooks, source_filter) = if filter.is_some() {
            let filtered: Arc<[Arc<HookEntry>]> = hooks
                .iter()
                .filter(|hook| hook_matches(hook, source_filter.as_ref(), filter))
                .cloned()
                .collect();
            if filtered.is_empty() {
                if signal.as_ref().is_some_and(AbortSignal::is_aborted) {
                    return Err(CoreError::Aborted);
                }
                return inner().await;
            }
            (filtered, None)
        } else {
            (hooks, source_filter)
        };
        let inner_cell: AsyncInnerCell = Arc::new(Mutex::new(Some(Box::new(move || {
            let fut = inner();
            Box::pin(async move {
                let out = fut.await?;
                Ok(Box::new(out) as Box<dyn Any + Send + Sync>)
            })
        }))));
        let any_payload: Arc<dyn Any + Send + Sync> = payload;
        let boxed = dispatch_cascade_async(
            E::NAME,
            hooks,
            0,
            source_filter,
            any_payload,
            signal,
            inner_cell,
        )
        .await?;
        boxed
            .downcast::<E::Output>()
            .map(|b| *b)
            .map_err(|_| event_type_mismatch::<E::Output>(E::NAME, "cascade output"))
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_cascade_sync(
    event_name: &'static str,
    hooks: &[Arc<HookEntry>],
    mut index: usize,
    source_filter: Option<&ContextFilter>,
    custom_filter: Option<&dyn Fn(&Context) -> bool>,
    payload: &dyn Any,
    signal: Option<&AbortSignal>,
    inner: &mut dyn FnMut() -> Result<Box<dyn Any + Send + Sync>, CoreError>,
) -> Result<Box<dyn Any + Send + Sync>, CoreError> {
    if signal.is_some_and(AbortSignal::is_aborted) {
        return Err(CoreError::Aborted);
    }
    while index < hooks.len() && !hook_matches(&hooks[index], source_filter, custom_filter) {
        index += 1;
    }
    if index >= hooks.len() {
        if signal.is_some_and(AbortSignal::is_aborted) {
            return Err(CoreError::Aborted);
        }
        return match std::panic::catch_unwind(AssertUnwindSafe(inner)) {
            Ok(res) => res,
            Err(panic_payload) => Err(CoreError::from_panic(
                panic_payload,
                &format!("cascade inner handler for event {event_name:?}"),
            )),
        };
    }
    let hook = &hooks[index];
    match &hook.callback {
        HookCallback::Cascade(cb) => {
            let mut called = false;
            let mut next = || {
                if called {
                    return Err(CoreError::custom("next() called multiple times"));
                }
                called = true;
                if signal.is_some_and(AbortSignal::is_aborted) {
                    return Err(CoreError::Aborted);
                }
                dispatch_cascade_sync(
                    event_name,
                    hooks,
                    index + 1,
                    source_filter,
                    custom_filter,
                    payload,
                    signal,
                    inner,
                )
            };
            match std::panic::catch_unwind(AssertUnwindSafe(|| cb(payload, &mut next))) {
                Ok(res) => res,
                Err(panic_payload) => Err(CoreError::from_panic(
                    panic_payload,
                    &format!("sync cascade listener for event {event_name:?}"),
                )),
            }
        }
        HookCallback::CascadeWithSignal(cb) => {
            let mut called = false;
            let mut next = || {
                if called {
                    return Err(CoreError::custom("next() called multiple times"));
                }
                called = true;
                if signal.is_some_and(AbortSignal::is_aborted) {
                    return Err(CoreError::Aborted);
                }
                dispatch_cascade_sync(
                    event_name,
                    hooks,
                    index + 1,
                    source_filter,
                    custom_filter,
                    payload,
                    signal,
                    inner,
                )
            };
            match std::panic::catch_unwind(AssertUnwindSafe(|| cb(payload, signal, &mut next))) {
                Ok(res) => res,
                Err(panic_payload) => Err(CoreError::from_panic(
                    panic_payload,
                    &format!("sync cascade listener for event {event_name:?}"),
                )),
            }
        }
        other => Err(CoreError::custom(incompatible_listener_message(
            event_name, "cascade", other,
        ))),
    }
}

type AsyncInnerCell = Arc<
    Mutex<
        Option<
            Box<
                dyn FnOnce() -> BoxFuture<'static, Result<Box<dyn Any + Send + Sync>, CoreError>>
                    + Send,
            >,
        >,
    >,
>;

fn dispatch_cascade_async(
    event_name: &'static str,
    hooks: Arc<[Arc<HookEntry>]>,
    mut index: usize,
    source_filter: Option<ContextFilter>,
    payload: Arc<dyn Any + Send + Sync>,
    signal: Option<AbortSignal>,
    inner: AsyncInnerCell,
) -> BoxFuture<'static, Result<Box<dyn Any + Send + Sync>, CoreError>> {
    Box::pin(async move {
        if signal.as_ref().is_some_and(AbortSignal::is_aborted) {
            return Err(CoreError::Aborted);
        }
        let no_custom: Option<&dyn Fn(&Context) -> bool> = None;
        while index < hooks.len() && !hook_matches(&hooks[index], source_filter.as_ref(), no_custom)
        {
            index += 1;
        }
        if index >= hooks.len() {
            if signal.as_ref().is_some_and(AbortSignal::is_aborted) {
                return Err(CoreError::Aborted);
            }
            let f = lock(&inner)
                .take()
                .ok_or_else(|| CoreError::custom("next() called multiple times"))?;
            return match std::panic::catch_unwind(AssertUnwindSafe(f)) {
                Ok(fut) => match AssertUnwindSafe(fut).catch_unwind().await {
                    Ok(res) => res,
                    Err(panic_payload) => Err(CoreError::from_panic(
                        panic_payload,
                        &format!("async cascade inner handler for event {event_name:?}"),
                    )),
                },
                Err(panic_payload) => Err(CoreError::from_panic(
                    panic_payload,
                    &format!("async cascade inner handler for event {event_name:?}"),
                )),
            };
        }
        let hook = Arc::clone(&hooks[index]);
        match &hook.callback {
            HookCallback::CascadeAsync(cb) => {
                let called = Arc::new(AtomicBool::new(false));
                let hooks_next = Arc::clone(&hooks);
                let source_filter_next = source_filter.clone();
                let payload_next = Arc::clone(&payload);
                let signal_next = signal.clone();
                let inner_next = Arc::clone(&inner);
                let next: AsyncCascadeNext = Arc::new(move || {
                    if called.swap(true, Ordering::SeqCst) {
                        return Box::pin(async {
                            Err(CoreError::custom("next() called multiple times"))
                        });
                    }
                    if signal_next.as_ref().is_some_and(AbortSignal::is_aborted) {
                        return Box::pin(async { Err(CoreError::Aborted) });
                    }
                    dispatch_cascade_async(
                        event_name,
                        Arc::clone(&hooks_next),
                        index + 1,
                        source_filter_next.clone(),
                        Arc::clone(&payload_next),
                        signal_next.clone(),
                        Arc::clone(&inner_next),
                    )
                });
                match std::panic::catch_unwind(AssertUnwindSafe(|| cb(payload, next))) {
                    Ok(fut) => match AssertUnwindSafe(fut).catch_unwind().await {
                        Ok(res) => res,
                        Err(panic_payload) => Err(CoreError::from_panic(
                            panic_payload,
                            &format!("async cascade listener for event {event_name:?}"),
                        )),
                    },
                    Err(panic_payload) => Err(CoreError::from_panic(
                        panic_payload,
                        &format!("async cascade listener for event {event_name:?}"),
                    )),
                }
            }
            HookCallback::CascadeAsyncWithSignal(cb) => {
                let called = Arc::new(AtomicBool::new(false));
                let hooks_next = Arc::clone(&hooks);
                let source_filter_next = source_filter.clone();
                let payload_next = Arc::clone(&payload);
                let signal_next = signal.clone();
                let inner_next = Arc::clone(&inner);
                let next: AsyncCascadeNext = Arc::new(move || {
                    if called.swap(true, Ordering::SeqCst) {
                        return Box::pin(async {
                            Err(CoreError::custom("next() called multiple times"))
                        });
                    }
                    if signal_next.as_ref().is_some_and(AbortSignal::is_aborted) {
                        return Box::pin(async { Err(CoreError::Aborted) });
                    }
                    dispatch_cascade_async(
                        event_name,
                        Arc::clone(&hooks_next),
                        index + 1,
                        source_filter_next.clone(),
                        Arc::clone(&payload_next),
                        signal_next.clone(),
                        Arc::clone(&inner_next),
                    )
                });
                match std::panic::catch_unwind(AssertUnwindSafe(|| cb(payload, signal, next))) {
                    Ok(fut) => match AssertUnwindSafe(fut).catch_unwind().await {
                        Ok(res) => res,
                        Err(panic_payload) => Err(CoreError::from_panic(
                            panic_payload,
                            &format!("async cascade listener for event {event_name:?}"),
                        )),
                    },
                    Err(panic_payload) => Err(CoreError::from_panic(
                        panic_payload,
                        &format!("async cascade listener for event {event_name:?}"),
                    )),
                }
            }
            other => Err(CoreError::custom(incompatible_listener_message(
                event_name,
                "cascade_async",
                other,
            ))),
        }
    })
}
