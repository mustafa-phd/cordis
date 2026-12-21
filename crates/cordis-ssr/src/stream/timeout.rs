//! Native and `wasm32-unknown-unknown` deadline and timeout helpers for `Suspense` futures.

#[cfg(not(target_arch = "wasm32"))]
use std::pin::Pin;
use std::time::Duration;

use futures_util::future::BoxFuture;

use crate::html::{Html, SsrError};

#[derive(Clone, Copy)]
pub(super) enum TimeoutReason {
    Boundary,
    Overall,
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) struct RenderDeadline {
    deadline: Option<tokio::time::Instant>,
    total: Option<Duration>,
}

#[cfg(not(target_arch = "wasm32"))]
impl RenderDeadline {
    pub(super) fn new(render_timeout: Option<Duration>) -> Self {
        let deadline = render_timeout.and_then(|dur| {
            if tokio::runtime::Handle::try_current().is_ok() {
                Some(tokio::time::Instant::now() + dur)
            } else {
                None
            }
        });
        Self {
            deadline,
            total: render_timeout,
        }
    }

    pub(super) fn remaining(&self) -> Option<Duration> {
        self.deadline
            .map(|d| d.saturating_duration_since(tokio::time::Instant::now()))
    }

    pub(super) fn sleep(&self) -> Option<Pin<Box<tokio::time::Sleep>>> {
        self.deadline.map(|d| Box::pin(tokio::time::sleep_until(d)))
    }

    pub(super) fn overall_timeout_error(&self) -> SsrError {
        let ms = self.total.map_or(0, |d| d.as_millis());
        SsrError::Timeout(format!("overall render timeout exceeded after {ms}ms"))
    }
}

#[cfg(target_arch = "wasm32")]
pub(super) struct RenderDeadline;

#[cfg(target_arch = "wasm32")]
impl RenderDeadline {
    pub(super) fn new(_render_timeout: Option<Duration>) -> Self {
        Self
    }

    pub(super) fn remaining(&self) -> Option<Duration> {
        None
    }
}

pub(super) fn effective_timeout(
    boundary: Option<Duration>,
    remaining_overall: Option<Duration>,
) -> Option<(Duration, TimeoutReason)> {
    match (boundary, remaining_overall) {
        (Some(b), Some(o)) => {
            if o <= b {
                Some((o, TimeoutReason::Overall))
            } else {
                Some((b, TimeoutReason::Boundary))
            }
        }
        (Some(b), None) => Some((b, TimeoutReason::Boundary)),
        (None, Some(o)) => Some((o, TimeoutReason::Overall)),
        (None, None) => None,
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) async fn await_with_timeout(
    fut: BoxFuture<'static, Result<Html, SsrError>>,
    limit: Option<(Duration, TimeoutReason)>,
    id: u64,
) -> Result<Html, SsrError> {
    let Some((dur, reason)) = limit else {
        return fut.await;
    };
    if tokio::runtime::Handle::try_current().is_err() {
        return fut.await;
    }
    match tokio::time::timeout(dur, fut).await {
        Ok(res) => res,
        Err(_) => match reason {
            TimeoutReason::Boundary => Err(SsrError::Timeout(format!(
                "suspense boundary {id} timed out after {}ms",
                dur.as_millis()
            ))),
            TimeoutReason::Overall => Err(SsrError::Timeout(format!(
                "overall render timeout exceeded while awaiting suspense boundary {id}"
            ))),
        },
    }
}

#[cfg(target_arch = "wasm32")]
pub(super) async fn await_with_timeout(
    fut: BoxFuture<'static, Result<Html, SsrError>>,
    _limit: Option<(Duration, TimeoutReason)>,
    _id: u64,
) -> Result<Html, SsrError> {
    fut.await
}
