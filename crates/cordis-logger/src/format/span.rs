use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;

#[cfg(target_arch = "wasm32")]
use std::pin::Pin;
#[cfg(target_arch = "wasm32")]
use std::task::{Context, Poll};

use crate::format::Logger;
use crate::level::LoggerLevel;
#[cfg(not(target_arch = "wasm32"))]
use crate::value::scope_trace_context;
#[cfg(target_arch = "wasm32")]
use crate::value::with_sync_trace_context;
use crate::value::{
    LogValue, LoggerType, SyncTraceContextGuard, TraceContext, current_trace_context,
    enter_sync_trace_context, write_hex_lower,
};

#[inline]
const fn level_to_logger_type(level: LoggerLevel) -> Option<LoggerType> {
    match level {
        LoggerLevel::Off => None,
        LoggerLevel::Error => Some(LoggerType::Error),
        LoggerLevel::Warn => Some(LoggerType::Warn),
        LoggerLevel::Info => Some(LoggerType::Info),
        LoggerLevel::Debug => Some(LoggerType::Debug),
    }
}

struct ActiveSpan {
    logger: Logger,
    name: String,
    level: LoggerLevel,
    start_ms: u64,
    extra_bindings: Option<BTreeMap<String, LogValue>>,
    active_trace: Option<TraceContext>,
    parent_span_id: Option<[u8; 8]>,
    is_error: bool,
}

struct AsyncSpanGuard {
    inner: Option<ActiveSpan>,
}

impl AsyncSpanGuard {
    #[inline]
    fn disabled() -> Self {
        Self { inner: None }
    }

    #[inline]
    fn active_trace_context(&self) -> Option<TraceContext> {
        self.inner.as_ref().and_then(|active| active.active_trace)
    }

    fn finish(mut self) {
        self.finish_inner();
    }

    fn finish_inner(&mut self) {
        let Some(active) = self.inner.take() else {
            return;
        };
        let ActiveSpan {
            logger,
            name,
            level,
            start_ms,
            extra_bindings,
            active_trace,
            parent_span_id,
            is_error,
        } = active;

        let end_ms = logger.service.now_ms();
        let duration_ms = end_ms.saturating_sub(start_ms);
        let is_panicking = std::thread::panicking();

        let span_recorded_status = extra_bindings
            .as_ref()
            .is_some_and(|map| map.contains_key("status"));

        let mut final_bindings = if logger.bindings.is_empty() {
            extra_bindings.unwrap_or_default()
        } else {
            let mut merged = (*logger.bindings).clone();
            if let Some(extra) = extra_bindings {
                merged.extend(extra);
            }
            merged
        };

        final_bindings.insert("span".to_string(), LogValue::String(name.clone()));
        final_bindings.insert(
            "duration_ms".to_string(),
            LogValue::Int(i64::try_from(duration_ms).unwrap_or(i64::MAX)),
        );
        if let Some(parent_bytes) = parent_span_id {
            let mut hex = String::with_capacity(16);
            write_hex_lower(&mut hex, &parent_bytes);
            final_bindings.insert("parent_span_id".to_string(), LogValue::String(hex));
        }

        if is_panicking {
            final_bindings.insert("status".to_string(), LogValue::String("panic".to_string()));
        } else if is_error {
            final_bindings.insert("status".to_string(), LogValue::String("error".to_string()));
        } else if !span_recorded_status {
            final_bindings.insert("status".to_string(), LogValue::String("ok".to_string()));
        }

        let Some(kind) = level_to_logger_type(level) else {
            return;
        };
        let shared_name = logger.resolved_shared_name();
        let shared_bindings = Arc::new(final_bindings);
        logger.service.log_shared_with_trace_and_ts(
            kind,
            level.as_u8(),
            vec![LogValue::String(name)],
            shared_name.as_ref(),
            logger.level,
            logger.fiber.as_deref(),
            &shared_bindings,
            active_trace,
            Some(end_ms),
        );
    }
}

impl Drop for AsyncSpanGuard {
    fn drop(&mut self) {
        self.finish_inner();
    }
}

/// RAII scope guard for measuring operation latency and scoping child W3C [`TraceContext`] spans.
///
/// Created via [`Logger::span`], [`Logger::span_with_level`], or [`Logger::span_with_bindings`].
/// When dropped (or explicitly closed with [`SpanGuard::finish`]), emits a structured completion
/// record carrying `span`, `duration_ms`, `status` (`"ok"`, `"error"`, or `"panic"`), and
/// optional `parent_span_id` in `Message.bindings` without changing the `Message` wire format.
///
/// When the span's severity level is filtered out by `LoggerService`'s atomic fast path at entry,
/// `SpanGuard` is a zero-allocation, zero-clock-read no-op.
///
/// # Thread Safety & Async Usage
///
/// `SpanGuard` is intentionally `!Send` and `!Sync` because it manages thread-local synchronous
/// [`TraceContext`] state. Use `SpanGuard` only within synchronous scopes; for asynchronous
/// operations that cross `.await` points, use [`Logger::timed_async`] instead.
///
/// Holding a `SpanGuard` across an `.await` inside `tokio::spawn` is rejected at compile time:
///
/// ```compile_fail,E0277
/// use cordis_logger::LoggerService;
///
/// fn spawn_with_sync_span(service: LoggerService) {
///     let logger = service.logger("app");
///     tokio::spawn(async move {
///         let _guard = logger.span("invalid.across.await");
///         tokio::task::yield_now().await;
///     });
/// }
/// ```
pub struct SpanGuard {
    inner: AsyncSpanGuard,
    sync_trace_guard: Option<SyncTraceContextGuard>,
}

impl SpanGuard {
    #[inline]
    fn disabled() -> Self {
        Self {
            inner: AsyncSpanGuard::disabled(),
            sync_trace_guard: None,
        }
    }

    /// Attaches a dynamic structured binding to this span's completion record.
    ///
    /// No-op with zero allocations when the span was disabled at entry.
    pub fn record(&mut self, key: impl Into<String>, value: impl Into<LogValue>) {
        let Some(active) = self.inner.inner.as_mut() else {
            return;
        };
        active
            .extra_bindings
            .get_or_insert_with(BTreeMap::new)
            .insert(key.into(), value.into());
    }

    /// Marks this span's outcome as `"error"` on normal completion (panics still emit `"panic"`).
    ///
    /// No-op when the span was disabled at entry.
    pub fn set_error(&mut self) {
        if let Some(active) = self.inner.inner.as_mut() {
            active.is_error = true;
        }
    }

    /// Returns elapsed milliseconds since span entry using `LoggerService`'s configured [`crate::ClockFn`].
    ///
    /// Returns `0` without invoking the clock when the span was disabled at entry.
    pub fn elapsed_ms(&self) -> u64 {
        let Some(active) = self.inner.inner.as_ref() else {
            return 0;
        };
        active
            .logger
            .service
            .now_ms()
            .saturating_sub(active.start_ms)
    }

    /// Closes this span immediately, emitting its completion record and restoring any previous
    /// [`TraceContext`] without double emission when the guard goes out of scope.
    pub fn finish(mut self) {
        self.finish_inner();
    }

    fn finish_inner(&mut self) {
        self.inner.finish_inner();
        // Explicitly drop sync trace guard after emission to restore previous TraceContext.
        drop(self.sync_trace_guard.take());
    }
}

impl Drop for SpanGuard {
    fn drop(&mut self) {
        self.finish_inner();
    }
}

#[cfg(target_arch = "wasm32")]
struct WasmScopedFuture<F> {
    ctx: TraceContext,
    fut: Pin<Box<F>>,
}

#[cfg(target_arch = "wasm32")]
impl<F: Future> Future for WasmScopedFuture<F> {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let ctx = self.ctx;
        with_sync_trace_context(ctx, || self.fut.as_mut().poll(cx))
    }
}

impl Logger {
    fn enter_async_span(
        &self,
        name: String,
        level: LoggerLevel,
        extra_bindings: Option<BTreeMap<String, LogValue>>,
    ) -> AsyncSpanGuard {
        let start_ms = self.service.now_ms();
        let parent_trace = self.trace_context.or_else(current_trace_context);
        let (active_trace, parent_span_id) = match parent_trace {
            Some(parent) => (Some(parent.child_span()), Some(parent.span_id)),
            None => (None, None),
        };

        AsyncSpanGuard {
            inner: Some(ActiveSpan {
                logger: self.clone(),
                name,
                level,
                start_ms,
                extra_bindings,
                active_trace,
                parent_span_id,
                is_error: false,
            }),
        }
    }

    fn enter_sync_span(
        &self,
        name: String,
        level: LoggerLevel,
        extra_bindings: Option<BTreeMap<String, LogValue>>,
    ) -> SpanGuard {
        let inner = self.enter_async_span(name, level, extra_bindings);
        let sync_trace_guard = inner.active_trace_context().map(enter_sync_trace_context);
        SpanGuard {
            inner,
            sync_trace_guard,
        }
    }

    /// Enters an `Info`-level scoped timing span returning an RAII [`SpanGuard`].
    ///
    /// Skips clock reads, binding allocations, and trace derivation when `Info` is disabled.
    pub fn span(&self, name: impl Into<String>) -> SpanGuard {
        self.span_with_level(name, LoggerLevel::Info)
    }

    /// Enters a scoped timing span at the specified [`LoggerLevel`] returning an RAII [`SpanGuard`].
    ///
    /// Skips clock reads, binding allocations, and trace derivation when `level` is disabled.
    pub fn span_with_level(&self, name: impl Into<String>, level: LoggerLevel) -> SpanGuard {
        if level_to_logger_type(level).is_none()
            || !self.service.is_level_enabled(level.as_u8(), self.level)
        {
            return SpanGuard::disabled();
        }
        self.enter_sync_span(name.into(), level, None)
    }

    /// Enters an `Info`-level scoped timing span with initial structured bindings.
    ///
    /// Skips clock reads, iterator consumption, binding allocations, and trace derivation
    /// when `Info` is disabled.
    pub fn span_with_bindings<K, I>(&self, name: impl Into<String>, bindings: I) -> SpanGuard
    where
        K: Into<String>,
        I: IntoIterator<Item = (K, LogValue)>,
    {
        let level = LoggerLevel::Info;
        if !self.service.is_level_enabled(level.as_u8(), self.level) {
            return SpanGuard::disabled();
        }
        let collected: BTreeMap<String, LogValue> =
            bindings.into_iter().map(|(k, v)| (k.into(), v)).collect();
        let extra = (!collected.is_empty()).then_some(collected);
        self.enter_sync_span(name.into(), level, extra)
    }

    /// Times a synchronous closure inside an `Info`-level span, emitting `duration_ms` and
    /// `status` (`"ok"` or `"panic"`) and restoring any previous [`TraceContext`] on exit or unwind.
    pub fn timed<R>(&self, name: impl Into<String>, f: impl FnOnce() -> R) -> R {
        let _guard = self.span(name);
        f()
    }

    /// Times an asynchronous future inside an `Info`-level span, scoping any derived child
    /// [`TraceContext`] across `.await` points and emitting `duration_ms` on completion, panic,
    /// or early drop.
    pub async fn timed_async<F>(&self, name: impl Into<String>, fut: F) -> F::Output
    where
        F: Future,
    {
        let level = LoggerLevel::Info;
        if !self.service.is_level_enabled(level.as_u8(), self.level) {
            return fut.await;
        }
        let guard = self.enter_async_span(name.into(), level, None);
        let child_trace = guard.active_trace_context();
        let out = {
            #[cfg(not(target_arch = "wasm32"))]
            {
                match child_trace {
                    Some(ctx) => scope_trace_context(ctx, fut).await,
                    None => fut.await,
                }
            }
            #[cfg(target_arch = "wasm32")]
            {
                match child_trace {
                    Some(ctx) => {
                        WasmScopedFuture {
                            ctx,
                            fut: Box::pin(fut),
                        }
                        .await
                    }
                    None => fut.await,
                }
            }
        };
        guard.finish();
        out
    }
}
