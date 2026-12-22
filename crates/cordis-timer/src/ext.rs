use std::future::Future;
use std::time::Duration;

use cordis_core::Scoped;

use crate::cron::CronSchedule;
use crate::interval::IntervalStream;
use crate::scheduled::Scheduled;
use crate::service::{TimerHandle, TimerService};
use crate::{ConflictPolicy, NamedTimerError, NamedTimerInfo, OverlapPolicy, TimerError};

/// Extension trait on [`Scoped<TimerService>`] that automatically binds every scheduled timer to
/// both `scoped.use_site()` (caller fiber) and `scoped.def_site()` (provider fiber).
pub trait TimerExt {
    /// Returns `true` if either the caller or provider fiber has been disposed.
    fn is_disposed(&self) -> bool;

    /// Invoke `callback` once after `delay`, returning a [`TimerHandle`] that cancels it.
    fn timeout_cb<F>(&self, delay: Duration, callback: F) -> TimerHandle
    where
        F: FnOnce() + Send + 'static;

    /// Resolve after `delay`, returning `Err(TimerError::Disposed)` if either fiber disposes first.
    fn timeout(&self, delay: Duration) -> impl Future<Output = Result<(), TimerError>> + Send;

    /// Invoke `callback` repeatedly every `delay`, returning a [`TimerHandle`] that stops it.
    fn interval_cb<F>(&self, delay: Duration, callback: F) -> TimerHandle
    where
        F: Fn() + Send + Sync + 'static;

    /// Spawn an async `callback` repeatedly every `delay` on `tokio`, honoring `overlap`.
    fn interval_async<F, Fut>(
        &self,
        delay: Duration,
        overlap: OverlapPolicy,
        callback: F,
    ) -> TimerHandle
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static;

    /// Yield every `delay` as an async [`IntervalStream`].
    fn interval(&self, delay: Duration) -> IntervalStream;

    /// Wrap `callback` so it executes at most once per `delay`.
    fn throttle<A, F>(&self, delay: Duration, no_trailing: bool, callback: F) -> Scheduled<A>
    where
        A: Send + 'static,
        F: Fn(A) + Send + Sync + 'static;

    /// Wrap `callback` so it executes `delay` after the most recent invocation.
    fn debounce<A, F>(&self, delay: Duration, callback: F) -> Scheduled<A>
    where
        A: Send + 'static,
        F: Fn(A) + Send + Sync + 'static;

    /// Invoke `callback` repeatedly according to a [`CronSchedule`].
    fn cron_cb<F>(&self, schedule: &CronSchedule, callback: F) -> TimerHandle
    where
        F: Fn() + Send + Sync + 'static;

    /// Spawn an async `callback` repeatedly according to a [`CronSchedule`].
    fn cron_async<F, Fut>(
        &self,
        schedule: &CronSchedule,
        overlap: OverlapPolicy,
        callback: F,
    ) -> TimerHandle
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static;

    /// Register a named recurring UTC cron job in the O(1) registry.
    fn named_cron_cb<F>(
        &self,
        name: impl Into<String>,
        schedule: CronSchedule,
        policy: ConflictPolicy,
        callback: F,
    ) -> Result<TimerHandle, NamedTimerError>
    where
        F: Fn() + Send + Sync + 'static;

    /// Register a named recurring async cron job in the O(1) registry.
    fn named_cron_async<F, Fut>(
        &self,
        name: impl Into<String>,
        schedule: CronSchedule,
        policy: ConflictPolicy,
        overlap: OverlapPolicy,
        callback: F,
    ) -> Result<TimerHandle, NamedTimerError>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static;

    /// Parse `expr` as a [`CronSchedule`] and register a named recurring UTC cron job.
    fn named_cron_expr_cb<F>(
        &self,
        name: impl Into<String>,
        expr: &str,
        policy: ConflictPolicy,
        callback: F,
    ) -> Result<TimerHandle, NamedTimerError>
    where
        F: Fn() + Send + Sync + 'static;

    /// Parse `expr` as a [`CronSchedule`] and register a named recurring async UTC cron job.
    fn named_cron_expr_async<F, Fut>(
        &self,
        name: impl Into<String>,
        expr: &str,
        policy: ConflictPolicy,
        overlap: OverlapPolicy,
        callback: F,
    ) -> Result<TimerHandle, NamedTimerError>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static;

    /// Parse `expr` with a fixed `utc_offset_secs` and register a named recurring cron job.
    fn named_cron_expr_with_offset_cb<F>(
        &self,
        name: impl Into<String>,
        expr: &str,
        utc_offset_secs: i32,
        policy: ConflictPolicy,
        callback: F,
    ) -> Result<TimerHandle, NamedTimerError>
    where
        F: Fn() + Send + Sync + 'static;

    /// Register a named recurring interval timer in the O(1) registry.
    fn named_interval_cb<F>(
        &self,
        name: impl Into<String>,
        delay: Duration,
        policy: ConflictPolicy,
        callback: F,
    ) -> Result<TimerHandle, NamedTimerError>
    where
        F: Fn() + Send + Sync + 'static;

    /// Register a named recurring async interval timer in the O(1) registry.
    fn named_interval_async<F, Fut>(
        &self,
        name: impl Into<String>,
        delay: Duration,
        policy: ConflictPolicy,
        overlap: OverlapPolicy,
        callback: F,
    ) -> Result<TimerHandle, NamedTimerError>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static;

    /// Register a named one-shot timeout timer in the O(1) registry.
    fn named_timeout_cb<F>(
        &self,
        name: impl Into<String>,
        delay: Duration,
        policy: ConflictPolicy,
        callback: F,
    ) -> Result<TimerHandle, NamedTimerError>
    where
        F: FnOnce() + Send + 'static;

    /// Immediately invokes the callback for an active named timer if neither fiber is disposed.
    fn trigger_named_timer(&self, name: &str) -> bool;

    /// Returns `true` if a named timer with `name` is currently active in O(1) time.
    fn has_named_timer(&self, name: &str) -> bool;

    /// Looks up metadata for an active named timer in O(1) time.
    fn get_named_timer(&self, name: &str) -> Option<NamedTimerInfo>;

    /// Returns the next scheduled UTC execution time (in Unix epoch milliseconds) for `name`.
    fn next_run_utc_ms(&self, name: &str) -> Option<i64>;

    /// Pauses an active named timer in O(1) time without removing its registration.
    fn pause_named_timer(&self, name: &str) -> bool;

    /// Resumes an active named timer in O(1) time.
    fn resume_named_timer(&self, name: &str) -> bool;

    /// Returns `Some(paused)` for an active named timer in O(1) time.
    fn is_named_timer_paused(&self, name: &str) -> Option<bool>;

    /// Cancels an active named timer in O(1) time.
    fn cancel_named_timer(&self, name: &str) -> bool;

    /// Returns the number of currently active named timers in O(1) time.
    fn named_timer_count(&self) -> usize;

    /// Returns metadata snapshots for all currently active named timers.
    fn list_named_timers(&self) -> Vec<NamedTimerInfo>;

    /// Cancels all scheduled timers on the underlying service and waits until all in-flight async
    /// executions have completed.
    fn drain(&self) -> impl Future<Output = ()> + Send;

    /// Cancels all scheduled timers on the underlying service and waits up to `timeout` for all
    /// in-flight async executions to complete.
    fn drain_timeout(
        &self,
        timeout: Duration,
    ) -> impl Future<Output = Result<(), TimerError>> + Send;
}

impl TimerExt for Scoped<TimerService> {
    fn is_disposed(&self) -> bool {
        TimerService::from_scoped(self).is_disposed()
    }

    fn timeout_cb<F>(&self, delay: Duration, callback: F) -> TimerHandle
    where
        F: FnOnce() + Send + 'static,
    {
        TimerService::from_scoped(self).timeout_cb(delay, callback)
    }

    fn timeout(&self, delay: Duration) -> impl Future<Output = Result<(), TimerError>> + Send {
        let timer = TimerService::from_scoped(self);
        async move { timer.timeout(delay).await }
    }

    fn interval_cb<F>(&self, delay: Duration, callback: F) -> TimerHandle
    where
        F: Fn() + Send + Sync + 'static,
    {
        TimerService::from_scoped(self).interval_cb(delay, callback)
    }

    fn interval_async<F, Fut>(
        &self,
        delay: Duration,
        overlap: OverlapPolicy,
        callback: F,
    ) -> TimerHandle
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        TimerService::from_scoped(self).interval_async(delay, overlap, callback)
    }

    fn interval(&self, delay: Duration) -> IntervalStream {
        TimerService::from_scoped(self).interval(delay)
    }

    fn throttle<A, F>(&self, delay: Duration, no_trailing: bool, callback: F) -> Scheduled<A>
    where
        A: Send + 'static,
        F: Fn(A) + Send + Sync + 'static,
    {
        TimerService::from_scoped(self).throttle(delay, no_trailing, callback)
    }

    fn debounce<A, F>(&self, delay: Duration, callback: F) -> Scheduled<A>
    where
        A: Send + 'static,
        F: Fn(A) + Send + Sync + 'static,
    {
        TimerService::from_scoped(self).debounce(delay, callback)
    }

    fn cron_cb<F>(&self, schedule: &CronSchedule, callback: F) -> TimerHandle
    where
        F: Fn() + Send + Sync + 'static,
    {
        TimerService::from_scoped(self).cron_cb(schedule, callback)
    }

    fn cron_async<F, Fut>(
        &self,
        schedule: &CronSchedule,
        overlap: OverlapPolicy,
        callback: F,
    ) -> TimerHandle
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        TimerService::from_scoped(self).cron_async(schedule, overlap, callback)
    }

    fn named_cron_cb<F>(
        &self,
        name: impl Into<String>,
        schedule: CronSchedule,
        policy: ConflictPolicy,
        callback: F,
    ) -> Result<TimerHandle, NamedTimerError>
    where
        F: Fn() + Send + Sync + 'static,
    {
        TimerService::from_scoped(self).named_cron_cb(name, schedule, policy, callback)
    }

    fn named_cron_async<F, Fut>(
        &self,
        name: impl Into<String>,
        schedule: CronSchedule,
        policy: ConflictPolicy,
        overlap: OverlapPolicy,
        callback: F,
    ) -> Result<TimerHandle, NamedTimerError>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        TimerService::from_scoped(self).named_cron_async(name, schedule, policy, overlap, callback)
    }

    fn named_cron_expr_cb<F>(
        &self,
        name: impl Into<String>,
        expr: &str,
        policy: ConflictPolicy,
        callback: F,
    ) -> Result<TimerHandle, NamedTimerError>
    where
        F: Fn() + Send + Sync + 'static,
    {
        TimerService::from_scoped(self).named_cron_expr_cb(name, expr, policy, callback)
    }

    fn named_cron_expr_async<F, Fut>(
        &self,
        name: impl Into<String>,
        expr: &str,
        policy: ConflictPolicy,
        overlap: OverlapPolicy,
        callback: F,
    ) -> Result<TimerHandle, NamedTimerError>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        TimerService::from_scoped(self).named_cron_expr_async(name, expr, policy, overlap, callback)
    }

    fn named_cron_expr_with_offset_cb<F>(
        &self,
        name: impl Into<String>,
        expr: &str,
        utc_offset_secs: i32,
        policy: ConflictPolicy,
        callback: F,
    ) -> Result<TimerHandle, NamedTimerError>
    where
        F: Fn() + Send + Sync + 'static,
    {
        TimerService::from_scoped(self).named_cron_expr_with_offset_cb(
            name,
            expr,
            utc_offset_secs,
            policy,
            callback,
        )
    }

    fn named_interval_cb<F>(
        &self,
        name: impl Into<String>,
        delay: Duration,
        policy: ConflictPolicy,
        callback: F,
    ) -> Result<TimerHandle, NamedTimerError>
    where
        F: Fn() + Send + Sync + 'static,
    {
        TimerService::from_scoped(self).named_interval_cb(name, delay, policy, callback)
    }

    fn named_interval_async<F, Fut>(
        &self,
        name: impl Into<String>,
        delay: Duration,
        policy: ConflictPolicy,
        overlap: OverlapPolicy,
        callback: F,
    ) -> Result<TimerHandle, NamedTimerError>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        TimerService::from_scoped(self).named_interval_async(name, delay, policy, overlap, callback)
    }

    fn named_timeout_cb<F>(
        &self,
        name: impl Into<String>,
        delay: Duration,
        policy: ConflictPolicy,
        callback: F,
    ) -> Result<TimerHandle, NamedTimerError>
    where
        F: FnOnce() + Send + 'static,
    {
        TimerService::from_scoped(self).named_timeout_cb(name, delay, policy, callback)
    }

    fn trigger_named_timer(&self, name: &str) -> bool {
        TimerService::from_scoped(self).trigger_named_timer(name)
    }

    fn has_named_timer(&self, name: &str) -> bool {
        self.inner().has_named_timer(name)
    }

    fn get_named_timer(&self, name: &str) -> Option<NamedTimerInfo> {
        self.inner().get_named_timer(name)
    }

    fn next_run_utc_ms(&self, name: &str) -> Option<i64> {
        self.inner().next_run_utc_ms(name)
    }

    fn pause_named_timer(&self, name: &str) -> bool {
        self.inner().pause_named_timer(name)
    }

    fn resume_named_timer(&self, name: &str) -> bool {
        self.inner().resume_named_timer(name)
    }

    fn is_named_timer_paused(&self, name: &str) -> Option<bool> {
        self.inner().is_named_timer_paused(name)
    }

    fn cancel_named_timer(&self, name: &str) -> bool {
        self.inner().cancel_named_timer(name)
    }

    fn named_timer_count(&self) -> usize {
        self.inner().named_timer_count()
    }

    fn list_named_timers(&self) -> Vec<NamedTimerInfo> {
        self.inner().list_named_timers()
    }

    fn drain(&self) -> impl Future<Output = ()> + Send {
        let timer = TimerService::from_scoped(self);
        async move { timer.drain().await }
    }

    fn drain_timeout(
        &self,
        timeout: Duration,
    ) -> impl Future<Output = Result<(), TimerError>> + Send {
        let timer = TimerService::from_scoped(self);
        async move { timer.drain_timeout(timeout).await }
    }
}
