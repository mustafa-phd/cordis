use crate::context::Context;
use crate::error::{AggregateError, CoreError};
use futures_util::FutureExt;
use futures_util::future::join_all;
use std::any::Any;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::emitter::EventEmitter;
use super::mode::{AsyncMode, EventKey, SyncMode};
use super::slots::{AsyncDispatchSlot, ErasedAsyncDispatchSlot};
use super::storage::{
    AsyncCallback, HookCallback, HookEntry, TypedAsyncItem, hook_matches,
    incompatible_listener_message, is_once_skip,
};

impl EventEmitter {
    /// Dispatches a [`SyncMode`] event synchronously to all matching listeners.
    /// Every matching listener runs even if an earlier listener errors; errors are
    /// collected into an [`AggregateError`].
    pub fn emit<E: EventKey<Mode = SyncMode>>(
        &self,
        payload: &E::Payload,
    ) -> Result<(), AggregateError> {
        self.emit_filtered::<E>(None, None, payload)
    }

    /// Dispatches a [`SyncMode`] event synchronously using `source`'s context filter.
    pub fn emit_with<E: EventKey<Mode = SyncMode>>(
        &self,
        source: &Context,
        payload: &E::Payload,
    ) -> Result<(), AggregateError> {
        self.emit_filtered::<E>(Some(source), None, payload)
    }

    /// Dispatches a [`SyncMode`] event synchronously with an optional source context and custom filter.
    pub fn emit_filtered<E: EventKey<Mode = SyncMode>>(
        &self,
        source: Option<&Context>,
        filter: Option<&dyn Fn(&Context) -> bool>,
        payload: &E::Payload,
    ) -> Result<(), AggregateError> {
        let (_, result) = self.emit_filtered_with_count::<E>(source, filter, payload);
        result
    }

    /// Dispatches a [`SyncMode`] event synchronously and returns the number of active
    /// listeners that handled the event alongside any [`AggregateError`].
    pub(crate) fn emit_with_count<E: EventKey<Mode = SyncMode>>(
        &self,
        payload: &E::Payload,
    ) -> (usize, Result<(), AggregateError>) {
        self.emit_filtered_with_count::<E>(None, None, payload)
    }

    /// Dispatches a [`SyncMode`] event synchronously with optional filtering, returning
    /// the number of active listeners that handled the event alongside any [`AggregateError`].
    pub(crate) fn emit_filtered_with_count<E: EventKey<Mode = SyncMode>>(
        &self,
        source: Option<&Context>,
        filter: Option<&dyn Fn(&Context) -> bool>,
        payload: &E::Payload,
    ) -> (usize, Result<(), AggregateError>) {
        let Some(snap_res) = self.inner.snapshot_typed_sync::<E>() else {
            return (0, Ok(()));
        };
        let source_filter = source.and_then(|ctx| ctx.filter_predicate());
        let mut matched = 0usize;
        let mut errors = Vec::new();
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
                            &format!("sync listener for event {:?}", E::NAME),
                        )),
                    };
                    match res {
                        Ok(_) => {
                            matched += 1;
                        }
                        Err(err) => {
                            if !is_once_skip(&err) {
                                matched += 1;
                                errors.push(err.to_string());
                            }
                        }
                    }
                }
            }
            Err(snap) => {
                let raw_bytes = match self.inner.encode_for_raw(E::NAME, &snap, payload) {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        errors.push(err.to_string());
                        None
                    }
                };
                for hook in snap.entries.iter() {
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
                                    &format!("sync listener for event {:?}", E::NAME),
                                )),
                            };
                            match res {
                                Ok(_) => {
                                    matched += 1;
                                }
                                Err(err) => {
                                    if !is_once_skip(&err) {
                                        matched += 1;
                                        errors.push(err.to_string());
                                    }
                                }
                            }
                        }
                        HookCallback::Raw(cb) => {
                            let Some(bytes) = raw_bytes.as_ref() else {
                                continue;
                            };
                            let res = match std::panic::catch_unwind(AssertUnwindSafe(|| {
                                cb(Arc::clone(bytes))
                            })) {
                                Ok(res) => res,
                                Err(panic_payload) => Err(CoreError::from_panic(
                                    panic_payload,
                                    &format!("raw listener for event {:?}", E::NAME),
                                )),
                            };
                            matched += 1;
                            if let Err(err) = res {
                                errors.push(err.to_string());
                            }
                        }
                        other => {
                            errors.push(incompatible_listener_message(E::NAME, "sync", other));
                        }
                    }
                }
            }
        }
        let result = if errors.is_empty() {
            Ok(())
        } else {
            Err(AggregateError::new(E::NAME, errors))
        };
        (matched, result)
    }

    /// Dispatches an [`AsyncMode`] event asynchronously to all matching listeners concurrently.
    pub async fn emit_async<E: EventKey<Mode = AsyncMode>>(
        &self,
        payload: Arc<E::Payload>,
    ) -> Result<(), AggregateError> {
        self.emit_async_filtered::<E>(None, None, payload).await
    }

    /// Dispatches an [`AsyncMode`] event asynchronously using `source`'s context filter.
    pub async fn emit_async_with<E: EventKey<Mode = AsyncMode>>(
        &self,
        source: &Context,
        payload: Arc<E::Payload>,
    ) -> Result<(), AggregateError> {
        self.emit_async_filtered::<E>(Some(source), None, payload)
            .await
    }

    /// Dispatches an [`AsyncMode`] event asynchronously with an optional source context and custom filter.
    pub async fn emit_async_filtered<E: EventKey<Mode = AsyncMode>>(
        &self,
        source: Option<&Context>,
        filter: Option<&(dyn Fn(&Context) -> bool + Sync)>,
        payload: Arc<E::Payload>,
    ) -> Result<(), AggregateError> {
        let Some(snap_res) = self.inner.snapshot_typed_async::<E>() else {
            return Ok(());
        };
        let source_filter = source.and_then(|ctx| ctx.filter_predicate());
        let mut errors: Vec<String> = Vec::new();
        match snap_res {
            Ok(typed_snap) => {
                let mut futs: Vec<AsyncDispatchSlot<E::Payload, E::Output>> =
                    if typed_snap.has_async {
                        Vec::with_capacity(typed_snap.entries.len())
                    } else {
                        Vec::new()
                    };
                for entry in typed_snap.entries.iter() {
                    if !hook_matches(&entry.hook, source_filter, filter) {
                        continue;
                    }
                    match &entry.callback {
                        TypedAsyncItem::Sync(cb) => {
                            if futs.is_empty() {
                                let res = match std::panic::catch_unwind(AssertUnwindSafe(|| {
                                    cb(&*payload)
                                })) {
                                    Ok(res) => res.map(|_| ()),
                                    Err(panic_payload) => Err(CoreError::from_panic(
                                        panic_payload,
                                        &format!("sync listener for event {:?}", E::NAME),
                                    )),
                                };
                                if let Err(err) = res
                                    && !is_once_skip(&err)
                                {
                                    errors.push(err.to_string());
                                }
                            } else {
                                futs.push(AsyncDispatchSlot::Sync {
                                    cb: Some(Arc::clone(cb)),
                                    payload: Some(Arc::clone(&payload)),
                                    event_name: E::NAME,
                                });
                            }
                        }
                        TypedAsyncItem::Async(cb) => {
                            match std::panic::catch_unwind(AssertUnwindSafe(|| {
                                cb(Arc::clone(&payload))
                            })) {
                                Ok(fut) => {
                                    futs.push(AsyncDispatchSlot::Async {
                                        fut,
                                        event_name: E::NAME,
                                    });
                                }
                                Err(panic_payload) => {
                                    let err = CoreError::from_panic(
                                        panic_payload,
                                        &format!("async listener for event {:?}", E::NAME),
                                    );
                                    errors.push(err.to_string());
                                }
                            }
                        }
                    }
                }
                if !futs.is_empty() {
                    let results = join_all(futs).await;
                    errors.extend(results.into_iter().filter_map(|r| match r {
                        Err(err) if !is_once_skip(&err) => Some(err.to_string()),
                        _ => None,
                    }));
                }
            }
            Err(snap) => {
                let mut futs: Vec<ErasedAsyncDispatchSlot> = Vec::new();
                let raw_bytes = match self.inner.encode_for_raw(E::NAME, &snap, &*payload) {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        errors.push(err.to_string());
                        None
                    }
                };
                for hook in snap.entries.iter() {
                    if !hook_matches(hook, source_filter, filter) {
                        continue;
                    }
                    match &hook.callback {
                        HookCallback::Sync(cb) => {
                            if futs.is_empty() {
                                let res = match std::panic::catch_unwind(AssertUnwindSafe(|| {
                                    (cb.erased)(&*payload)
                                })) {
                                    Ok(res) => res.map(|_| ()),
                                    Err(panic_payload) => Err(CoreError::from_panic(
                                        panic_payload,
                                        &format!("sync listener for event {:?}", E::NAME),
                                    )),
                                };
                                if let Err(err) = res
                                    && !is_once_skip(&err)
                                {
                                    errors.push(err.to_string());
                                }
                            } else {
                                let any_payload: Arc<dyn Any + Send + Sync> = payload.clone();
                                futs.push(ErasedAsyncDispatchSlot::Sync {
                                    cb: Some(Arc::clone(&cb.erased)),
                                    payload: Some(any_payload),
                                    event_name: E::NAME,
                                });
                            }
                        }
                        HookCallback::Async(cb) => {
                            let any_payload: Arc<dyn Any + Send + Sync> = payload.clone();
                            match std::panic::catch_unwind(AssertUnwindSafe(|| {
                                (cb.erased)(any_payload)
                            })) {
                                Ok(fut) => {
                                    futs.push(ErasedAsyncDispatchSlot::Async {
                                        fut,
                                        event_name: E::NAME,
                                    });
                                }
                                Err(panic_payload) => {
                                    let err = CoreError::from_panic(
                                        panic_payload,
                                        &format!("async listener for event {:?}", E::NAME),
                                    );
                                    errors.push(err.to_string());
                                }
                            }
                        }
                        HookCallback::Raw(cb) => {
                            let Some(bytes) = raw_bytes.as_ref().map(Arc::clone) else {
                                continue;
                            };
                            if futs.is_empty() {
                                let res = match std::panic::catch_unwind(AssertUnwindSafe(|| {
                                    cb(bytes)
                                })) {
                                    Ok(res) => res,
                                    Err(panic_payload) => Err(CoreError::from_panic(
                                        panic_payload,
                                        &format!("raw listener for event {:?}", E::NAME),
                                    )),
                                };
                                if let Err(err) = res {
                                    errors.push(err.to_string());
                                }
                            } else {
                                futs.push(ErasedAsyncDispatchSlot::Raw {
                                    cb: Some(Arc::clone(cb)),
                                    bytes: Some(bytes),
                                    event_name: E::NAME,
                                });
                            }
                        }
                        other => {
                            errors.push(incompatible_listener_message(E::NAME, "async", other));
                        }
                    }
                }
                if !futs.is_empty() {
                    let results = join_all(futs).await;
                    errors.extend(results.into_iter().filter_map(|r| match r {
                        Err(err) if !is_once_skip(&err) => Some(err.to_string()),
                        _ => None,
                    }));
                }
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(AggregateError::new(E::NAME, errors))
        }
    }

    /// Dispatches an [`AsyncMode`] event sequentially in bucket order, awaiting each matching
    /// listener before starting the next and collecting all errors into an [`AggregateError`].
    pub async fn emit_serial<E: EventKey<Mode = AsyncMode>>(
        &self,
        payload: Arc<E::Payload>,
    ) -> Result<(), AggregateError> {
        self.emit_serial_filtered::<E>(None, None, payload).await
    }

    /// Dispatches an [`AsyncMode`] event sequentially using `source`'s context filter.
    pub async fn emit_serial_with<E: EventKey<Mode = AsyncMode>>(
        &self,
        source: &Context,
        payload: Arc<E::Payload>,
    ) -> Result<(), AggregateError> {
        self.emit_serial_filtered::<E>(Some(source), None, payload)
            .await
    }

    /// Dispatches an [`AsyncMode`] event sequentially with an optional source context and custom filter.
    pub async fn emit_serial_filtered<E: EventKey<Mode = AsyncMode>>(
        &self,
        source: Option<&Context>,
        filter: Option<&(dyn Fn(&Context) -> bool + Sync)>,
        payload: Arc<E::Payload>,
    ) -> Result<(), AggregateError> {
        let Some(snap) = self.inner.snapshot_hooks(E::NAME) else {
            return Ok(());
        };
        let source_filter = source.and_then(|ctx| ctx.filter_predicate());
        let mut errors: Vec<String> = Vec::new();
        let raw_bytes = match self.inner.encode_for_raw(E::NAME, &snap, &*payload) {
            Ok(bytes) => bytes,
            Err(err) => {
                errors.push(err.to_string());
                None
            }
        };
        for hook in snap.entries.iter() {
            if !hook_matches(hook, source_filter, filter) {
                continue;
            }
            let res: Result<(), CoreError> = match &hook.callback {
                HookCallback::Sync(cb) => {
                    match std::panic::catch_unwind(AssertUnwindSafe(|| (cb.erased)(&*payload))) {
                        Ok(res) => res.map(|_| ()),
                        Err(panic_payload) => Err(CoreError::from_panic(
                            panic_payload,
                            &format!("sync listener for event {:?}", E::NAME),
                        )),
                    }
                }
                HookCallback::Async(cb) => {
                    let any_payload: Arc<dyn Any + Send + Sync> = payload.clone();
                    match std::panic::catch_unwind(AssertUnwindSafe(|| (cb.erased)(any_payload))) {
                        Ok(fut) => match AssertUnwindSafe(fut).catch_unwind().await {
                            Ok(res) => res.map(|_| ()),
                            Err(panic_payload) => Err(CoreError::from_panic(
                                panic_payload,
                                &format!("async listener for event {:?}", E::NAME),
                            )),
                        },
                        Err(panic_payload) => Err(CoreError::from_panic(
                            panic_payload,
                            &format!("async listener for event {:?}", E::NAME),
                        )),
                    }
                }
                HookCallback::Raw(cb) => {
                    let Some(bytes) = raw_bytes.as_ref() else {
                        continue;
                    };
                    match std::panic::catch_unwind(AssertUnwindSafe(|| cb(Arc::clone(bytes)))) {
                        Ok(res) => res,
                        Err(panic_payload) => Err(CoreError::from_panic(
                            panic_payload,
                            &format!("raw listener for event {:?}", E::NAME),
                        )),
                    }
                }
                other => {
                    errors.push(incompatible_listener_message(E::NAME, "serial", other));
                    continue;
                }
            };
            if let Err(err) = res
                && !is_once_skip(&err)
            {
                errors.push(err.to_string());
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(AggregateError::new(E::NAME, errors))
        }
    }

    /// Dispatches a raw `postcard` payload synchronously to matching [`EventEmitter::on_raw`]
    /// listeners and, when a codec is registered for `name`, decodes once and delivers to
    /// matching synchronous typed listeners.
    pub fn emit_raw(&self, name: &str, payload: Arc<[u8]>) -> Result<(), AggregateError> {
        self.emit_raw_filtered(name, None, None, payload)
    }

    /// Dispatches a raw `postcard` payload synchronously with optional source and custom filters.
    pub fn emit_raw_filtered(
        &self,
        name: &str,
        source: Option<&Context>,
        filter: Option<&dyn Fn(&Context) -> bool>,
        payload: Arc<[u8]>,
    ) -> Result<(), AggregateError> {
        let Some(snap) = self.inner.snapshot_hooks(name) else {
            return Ok(());
        };
        let source_filter = source.and_then(|ctx| ctx.filter_predicate());
        let mut errors: Vec<String> = Vec::new();
        let typed_payload = match self.inner.decode_for_typed(name, &snap, &payload) {
            Ok(val) => val,
            Err(err) => {
                errors.push(err.to_string());
                None
            }
        };
        for hook in snap.entries.iter() {
            if !hook_matches(hook, source_filter, filter) {
                continue;
            }
            let res: Result<(), CoreError> = match &hook.callback {
                HookCallback::Raw(cb) => {
                    match std::panic::catch_unwind(AssertUnwindSafe(|| cb(Arc::clone(&payload)))) {
                        Ok(res) => res,
                        Err(panic_payload) => Err(CoreError::from_panic(
                            panic_payload,
                            &format!("raw listener for event {name:?}"),
                        )),
                    }
                }
                HookCallback::Sync(cb) => {
                    let Some(typed) = typed_payload.as_ref() else {
                        continue;
                    };
                    match std::panic::catch_unwind(AssertUnwindSafe(|| (cb.erased)(&**typed))) {
                        Ok(res) => res.map(|_| ()),
                        Err(panic_payload) => Err(CoreError::from_panic(
                            panic_payload,
                            &format!("sync listener for raw event {name:?}"),
                        )),
                    }
                }
                _ => continue,
            };
            if let Err(err) = res
                && !is_once_skip(&err)
            {
                errors.push(err.to_string());
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(AggregateError::new(name, errors))
        }
    }

    /// Dispatches a raw `postcard` payload asynchronously to matching [`EventEmitter::on_raw`]
    /// listeners and, when a codec is registered for `name`, decodes once and delivers to both
    /// synchronous and asynchronous typed listeners.
    pub async fn emit_raw_async(
        &self,
        name: &str,
        payload: Arc<[u8]>,
    ) -> Result<(), AggregateError> {
        self.emit_raw_async_filtered(name, None, None, payload)
            .await
    }

    /// Dispatches a raw `postcard` payload asynchronously with optional source and custom filters.
    pub async fn emit_raw_async_filtered(
        &self,
        name: &str,
        source: Option<&Context>,
        filter: Option<&(dyn Fn(&Context) -> bool + Sync)>,
        payload: Arc<[u8]>,
    ) -> Result<(), AggregateError> {
        let Some(snap) = self.inner.snapshot_hooks(name) else {
            return Ok(());
        };
        let source_filter = source.and_then(|ctx| ctx.filter_predicate());
        let mut errors: Vec<String> = Vec::new();
        let typed_payload = match self.inner.decode_for_typed(name, &snap, &payload) {
            Ok(val) => val,
            Err(err) => {
                errors.push(err.to_string());
                None
            }
        };
        let mut async_hooks: Vec<(Arc<HookEntry>, AsyncCallback)> = Vec::new();
        for hook in snap.entries.iter() {
            if !hook_matches(hook, source_filter, filter) {
                continue;
            }
            match &hook.callback {
                HookCallback::Raw(cb) => {
                    let res = match std::panic::catch_unwind(AssertUnwindSafe(|| {
                        cb(Arc::clone(&payload))
                    })) {
                        Ok(res) => res,
                        Err(panic_payload) => Err(CoreError::from_panic(
                            panic_payload,
                            &format!("raw listener for event {name:?}"),
                        )),
                    };
                    if let Err(err) = res {
                        errors.push(err.to_string());
                    }
                }
                HookCallback::Sync(cb) => {
                    let Some(typed) = typed_payload.as_ref() else {
                        continue;
                    };
                    let res = match std::panic::catch_unwind(AssertUnwindSafe(|| {
                        (cb.erased)(&**typed)
                    })) {
                        Ok(res) => res.map(|_| ()),
                        Err(panic_payload) => Err(CoreError::from_panic(
                            panic_payload,
                            &format!("sync listener for raw event {name:?}"),
                        )),
                    };
                    if let Err(err) = res
                        && !is_once_skip(&err)
                    {
                        errors.push(err.to_string());
                    }
                }
                HookCallback::Async(cb) if typed_payload.is_some() => {
                    async_hooks.push((Arc::clone(hook), Arc::clone(&cb.erased)));
                }
                _ => {}
            }
        }
        if let Some(typed) = typed_payload {
            for (hook, cb) in async_hooks {
                if hook.removed.load(Ordering::Acquire) {
                    continue;
                }
                let res =
                    match std::panic::catch_unwind(AssertUnwindSafe(|| cb(Arc::clone(&typed)))) {
                        Ok(fut) => match AssertUnwindSafe(fut).catch_unwind().await {
                            Ok(res) => res.map(|_| ()),
                            Err(panic_payload) => Err(CoreError::from_panic(
                                panic_payload,
                                &format!("async listener for raw event {name:?}"),
                            )),
                        },
                        Err(panic_payload) => Err(CoreError::from_panic(
                            panic_payload,
                            &format!("async listener for raw event {name:?}"),
                        )),
                    };
                if let Err(err) = res
                    && !is_once_skip(&err)
                {
                    errors.push(err.to_string());
                }
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(AggregateError::new(name, errors))
        }
    }
}
