use crate::error::CoreError;
use futures_util::future::BoxFuture;
use std::any::Any;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;

use super::storage::{RawCallback, SyncCallback, TypedSyncFn};

pub(super) enum AsyncDispatchSlot<P, O> {
    Async {
        fut: BoxFuture<'static, Result<O, CoreError>>,
        event_name: &'static str,
    },
    Sync {
        cb: Option<TypedSyncFn<P, O>>,
        payload: Option<Arc<P>>,
        event_name: &'static str,
    },
}

impl<P, O> Unpin for AsyncDispatchSlot<P, O> {}

impl<P, O> std::future::Future for AsyncDispatchSlot<P, O> {
    type Output = Result<(), CoreError>;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        match self.get_mut() {
            Self::Async { fut, event_name } => {
                match std::panic::catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(cx))) {
                    Ok(std::task::Poll::Ready(res)) => std::task::Poll::Ready(res.map(|_| ())),
                    Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
                    Err(panic_payload) => std::task::Poll::Ready(Err(CoreError::from_panic(
                        panic_payload,
                        &format!("async listener for event {:?}", *event_name),
                    ))),
                }
            }
            Self::Sync {
                cb,
                payload,
                event_name,
            } => {
                let (Some(cb), Some(payload)) = (cb.take(), payload.take()) else {
                    return std::task::Poll::Ready(Ok(()));
                };
                let res = match std::panic::catch_unwind(AssertUnwindSafe(|| cb(&*payload))) {
                    Ok(res) => res.map(|_| ()),
                    Err(panic_payload) => Err(CoreError::from_panic(
                        panic_payload,
                        &format!("sync listener for event {:?}", *event_name),
                    )),
                };
                std::task::Poll::Ready(res)
            }
        }
    }
}

pub(super) enum ErasedAsyncDispatchSlot {
    Async {
        fut: BoxFuture<'static, Result<Box<dyn Any + Send + Sync>, CoreError>>,
        event_name: &'static str,
    },
    Sync {
        cb: Option<SyncCallback>,
        payload: Option<Arc<dyn Any + Send + Sync>>,
        event_name: &'static str,
    },
    Raw {
        cb: Option<RawCallback>,
        bytes: Option<Arc<[u8]>>,
        event_name: &'static str,
    },
}

impl Unpin for ErasedAsyncDispatchSlot {}

impl std::future::Future for ErasedAsyncDispatchSlot {
    type Output = Result<(), CoreError>;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        match self.get_mut() {
            Self::Async { fut, event_name } => {
                match std::panic::catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(cx))) {
                    Ok(std::task::Poll::Ready(res)) => std::task::Poll::Ready(res.map(|_| ())),
                    Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
                    Err(panic_payload) => std::task::Poll::Ready(Err(CoreError::from_panic(
                        panic_payload,
                        &format!("async listener for event {:?}", *event_name),
                    ))),
                }
            }
            Self::Sync {
                cb,
                payload,
                event_name,
            } => {
                let (Some(cb), Some(payload)) = (cb.take(), payload.take()) else {
                    return std::task::Poll::Ready(Ok(()));
                };
                let res = match std::panic::catch_unwind(AssertUnwindSafe(|| cb(&*payload))) {
                    Ok(res) => res.map(|_| ()),
                    Err(panic_payload) => Err(CoreError::from_panic(
                        panic_payload,
                        &format!("sync listener for event {:?}", *event_name),
                    )),
                };
                std::task::Poll::Ready(res)
            }
            Self::Raw {
                cb,
                bytes,
                event_name,
            } => {
                let (Some(cb), Some(bytes)) = (cb.take(), bytes.take()) else {
                    return std::task::Poll::Ready(Ok(()));
                };
                let res = match std::panic::catch_unwind(AssertUnwindSafe(|| cb(bytes))) {
                    Ok(res) => res,
                    Err(panic_payload) => Err(CoreError::from_panic(
                        panic_payload,
                        &format!("raw listener for event {:?}", *event_name),
                    )),
                };
                std::task::Poll::Ready(res)
            }
        }
    }
}
