use crate::context::Context;
use crate::error::CoreError;
use futures_util::FutureExt;
use std::any::Any;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;

use super::emitter::EventEmitter;
use super::mode::{AsyncMode, EventKey, SyncMode};
use super::storage::{
    HookCallback, event_type_mismatch, hook_matches, incompatible_listener_message, is_once_skip,
};

impl EventEmitter {
    /// Dispatches a [`SyncMode`] event synchronously in order until a listener returns `Ok(Some(value))`.
    pub fn bail<E, R>(&self, payload: &E::Payload) -> Result<Option<R>, CoreError>
    where
        E: EventKey<Mode = SyncMode, Output = Option<R>>,
        R: Send + Sync + 'static,
    {
        self.bail_filtered::<E, R>(None, None, payload)
    }

    /// Dispatches a [`SyncMode`] event synchronously with filtering until a listener returns `Ok(Some(value))`.
    pub fn bail_filtered<E, R>(
        &self,
        source: Option<&Context>,
        filter: Option<&dyn Fn(&Context) -> bool>,
        payload: &E::Payload,
    ) -> Result<Option<R>, CoreError>
    where
        E: EventKey<Mode = SyncMode, Output = Option<R>>,
        R: Send + Sync + 'static,
    {
        let Some(snap_res) = self.inner.snapshot_typed_sync::<E>() else {
            return Ok(None);
        };
        let source_filter = source.and_then(|ctx| ctx.filter_predicate());
        match snap_res {
            Ok(typed_snap) => {
                for entry in typed_snap.entries.iter() {
                    if !hook_matches(&entry.hook, source_filter, filter) {
                        continue;
                    }
                    let res = match std::panic::catch_unwind(AssertUnwindSafe(|| {
                        (entry.callback)(payload)
                    })) {
                        Ok(res) => res,
                        Err(panic_payload) => Err(CoreError::from_panic(
                            panic_payload,
                            &format!("sync bail listener for event {:?}", E::NAME),
                        )),
                    };
                    match res {
                        Ok(Some(val)) => return Ok(Some(val)),
                        Ok(None) => {}
                        Err(err) if is_once_skip(&err) => continue,
                        Err(err) => return Err(err),
                    }
                }
            }
            Err(snap) => {
                let hooks = snap.entries;
                for hook in hooks.iter() {
                    if !hook_matches(hook, source_filter, filter) {
                        continue;
                    }
                    match &hook.callback {
                        HookCallback::Sync(cb) => {
                            let res = match std::panic::catch_unwind(AssertUnwindSafe(|| {
                                (cb.erased)(payload)
                            })) {
                                Ok(res) => res,
                                Err(panic_payload) => Err(CoreError::from_panic(
                                    panic_payload,
                                    &format!("sync bail listener for event {:?}", E::NAME),
                                )),
                            };
                            match res {
                                Ok(boxed) => {
                                    let out = boxed.downcast::<Option<R>>().map(|b| *b).map_err(
                                        |_| {
                                            event_type_mismatch::<Option<R>>(E::NAME, "bail output")
                                        },
                                    )?;
                                    if out.is_some() {
                                        return Ok(out);
                                    }
                                }
                                Err(err) if is_once_skip(&err) => continue,
                                Err(err) => return Err(err),
                            }
                        }
                        other => {
                            return Err(CoreError::custom(incompatible_listener_message(
                                E::NAME,
                                "sync",
                                other,
                            )));
                        }
                    }
                }
            }
        }
        Ok(None)
    }

    /// Dispatches an [`AsyncMode`] event asynchronously in order, awaiting each matching
    /// listener until one returns `Ok(Some(value))`.
    pub async fn bail_async<E, R>(&self, payload: Arc<E::Payload>) -> Result<Option<R>, CoreError>
    where
        E: EventKey<Mode = AsyncMode, Output = Option<R>>,
        R: Send + Sync + 'static,
    {
        self.bail_async_filtered::<E, R>(None, None, payload).await
    }

    /// Dispatches an [`AsyncMode`] event asynchronously in order with filtering.
    pub async fn bail_async_filtered<E, R>(
        &self,
        source: Option<&Context>,
        filter: Option<&(dyn Fn(&Context) -> bool + Sync)>,
        payload: Arc<E::Payload>,
    ) -> Result<Option<R>, CoreError>
    where
        E: EventKey<Mode = AsyncMode, Output = Option<R>>,
        R: Send + Sync + 'static,
    {
        let Some(snap) = self.inner.snapshot_hooks(E::NAME) else {
            return Ok(None);
        };
        let hooks = snap.entries;
        let source_filter = source.and_then(|ctx| ctx.filter_predicate());
        for hook in hooks.iter() {
            if !hook_matches(hook, source_filter, filter) {
                continue;
            }
            let res = match &hook.callback {
                HookCallback::Sync(cb) => {
                    match std::panic::catch_unwind(AssertUnwindSafe(|| (cb.erased)(&*payload))) {
                        Ok(res) => res,
                        Err(panic_payload) => Err(CoreError::from_panic(
                            panic_payload,
                            &format!("sync bail listener for event {:?}", E::NAME),
                        )),
                    }
                }
                HookCallback::Async(cb) => {
                    let any_payload: Arc<dyn Any + Send + Sync> = payload.clone();
                    match std::panic::catch_unwind(AssertUnwindSafe(|| (cb.erased)(any_payload))) {
                        Ok(fut) => match AssertUnwindSafe(fut).catch_unwind().await {
                            Ok(res) => res,
                            Err(panic_payload) => Err(CoreError::from_panic(
                                panic_payload,
                                &format!("async bail listener for event {:?}", E::NAME),
                            )),
                        },
                        Err(panic_payload) => Err(CoreError::from_panic(
                            panic_payload,
                            &format!("async bail listener for event {:?}", E::NAME),
                        )),
                    }
                }
                other => {
                    return Err(CoreError::custom(incompatible_listener_message(
                        E::NAME,
                        "async",
                        other,
                    )));
                }
            };
            match res {
                Ok(boxed) => {
                    let out = boxed
                        .downcast::<Option<R>>()
                        .map(|b| *b)
                        .map_err(|_| event_type_mismatch::<Option<R>>(E::NAME, "bail output"))?;
                    if out.is_some() {
                        return Ok(out);
                    }
                }
                Err(err) if is_once_skip(&err) => continue,
                Err(err) => return Err(err),
            }
        }
        Ok(None)
    }
}
