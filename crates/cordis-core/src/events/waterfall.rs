use crate::context::Context;
use crate::error::CoreError;
use futures_util::FutureExt;
use std::any::Any;
use std::panic::AssertUnwindSafe;

use super::emitter::EventEmitter;
use super::mode::{EventKey, WaterfallMode};
use super::storage::{
    HookCallback, event_type_mismatch, hook_matches, incompatible_listener_message,
};

impl EventEmitter {
    /// Runs a synchronous [`WaterfallMode`] transform pipeline, threading owned `E::Payload`
    /// through each matching [`EventEmitter::on_map`] stage in bucket order and short-circuiting
    /// on the first error.
    pub fn waterfall<E: EventKey<Mode = WaterfallMode>>(
        &self,
        initial: E::Payload,
    ) -> Result<E::Payload, CoreError> {
        self.waterfall_filtered::<E>(None, None, initial)
    }

    /// Runs a synchronous [`WaterfallMode`] transform pipeline with optional source and custom filters.
    pub fn waterfall_filtered<E: EventKey<Mode = WaterfallMode>>(
        &self,
        source: Option<&Context>,
        filter: Option<&dyn Fn(&Context) -> bool>,
        initial: E::Payload,
    ) -> Result<E::Payload, CoreError> {
        let Some(snap) = self.inner.snapshot_hooks(E::NAME) else {
            return Ok(initial);
        };
        let source_filter = source.and_then(|ctx| ctx.filter_predicate());
        let mut current: Box<dyn Any + Send + Sync> = Box::new(initial);
        for hook in snap.entries.iter() {
            if !hook_matches(hook, source_filter, filter) {
                continue;
            }
            match &hook.callback {
                HookCallback::Map(cb) => {
                    current = match std::panic::catch_unwind(AssertUnwindSafe(|| cb(current))) {
                        Ok(res) => res?,
                        Err(panic_payload) => {
                            return Err(CoreError::from_panic(
                                panic_payload,
                                &format!("waterfall mapper for event {:?}", E::NAME),
                            ));
                        }
                    };
                }
                HookCallback::Raw(_) => continue,
                other => {
                    return Err(CoreError::custom(incompatible_listener_message(
                        E::NAME,
                        "waterfall",
                        other,
                    )));
                }
            }
        }
        current
            .downcast::<E::Payload>()
            .map(|b| *b)
            .map_err(|_| event_type_mismatch::<E::Payload>(E::NAME, "waterfall output"))
    }

    /// Runs an asynchronous [`WaterfallMode`] transform pipeline, threading owned `E::Payload`
    /// through each matching [`EventEmitter::on_map`] and [`EventEmitter::on_map_async`] stage
    /// in bucket order and short-circuiting on the first error.
    pub async fn waterfall_async<E: EventKey<Mode = WaterfallMode>>(
        &self,
        initial: E::Payload,
    ) -> Result<E::Payload, CoreError> {
        self.waterfall_async_filtered::<E>(None, None, initial)
            .await
    }

    /// Runs an asynchronous [`WaterfallMode`] transform pipeline with optional source and custom filters.
    pub async fn waterfall_async_filtered<E: EventKey<Mode = WaterfallMode>>(
        &self,
        source: Option<&Context>,
        filter: Option<&(dyn Fn(&Context) -> bool + Sync)>,
        initial: E::Payload,
    ) -> Result<E::Payload, CoreError> {
        let Some(snap) = self.inner.snapshot_hooks(E::NAME) else {
            return Ok(initial);
        };
        let source_filter = source.and_then(|ctx| ctx.filter_predicate());
        let mut current: Box<dyn Any + Send + Sync> = Box::new(initial);
        for hook in snap.entries.iter() {
            if !hook_matches(hook, source_filter, filter) {
                continue;
            }
            match &hook.callback {
                HookCallback::Map(cb) => {
                    current = match std::panic::catch_unwind(AssertUnwindSafe(|| cb(current))) {
                        Ok(res) => res?,
                        Err(panic_payload) => {
                            return Err(CoreError::from_panic(
                                panic_payload,
                                &format!("waterfall mapper for event {:?}", E::NAME),
                            ));
                        }
                    };
                }
                HookCallback::MapAsync(cb) => {
                    current = match std::panic::catch_unwind(AssertUnwindSafe(|| cb(current))) {
                        Ok(fut) => match AssertUnwindSafe(fut).catch_unwind().await {
                            Ok(res) => res?,
                            Err(panic_payload) => {
                                return Err(CoreError::from_panic(
                                    panic_payload,
                                    &format!("async waterfall mapper for event {:?}", E::NAME),
                                ));
                            }
                        },
                        Err(panic_payload) => {
                            return Err(CoreError::from_panic(
                                panic_payload,
                                &format!("async waterfall mapper for event {:?}", E::NAME),
                            ));
                        }
                    };
                }
                HookCallback::Raw(_) => continue,
                other => {
                    return Err(CoreError::custom(incompatible_listener_message(
                        E::NAME,
                        "waterfall_async",
                        other,
                    )));
                }
            }
        }
        current
            .downcast::<E::Payload>()
            .map(|b| *b)
            .map_err(|_| event_type_mismatch::<E::Payload>(E::NAME, "waterfall output"))
    }
}
