use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cordis_core::lock::lock;
use tokio::task::AbortHandle;
use tokio::time::Instant;

use crate::cron::CronSchedule;
use crate::scope::TimerSubscription;
use crate::service::{
    InFlightTracker, NO_NEXT_RUN, TimerHandle, TimerService, current_utc_ms, make_async_dispatcher,
    normalize_interval_delay, spawn_cron_task,
};
use crate::{ConflictPolicy, NamedTimerError, NamedTimerInfo, NamedTimerKind, OverlapPolicy};

fn read_timestamp(atom: &AtomicI64) -> Option<i64> {
    match atom.load(Ordering::Acquire) {
        NO_NEXT_RUN => None,
        ms => Some(ms),
    }
}

fn duration_to_ms_u64(delay: Duration) -> u64 {
    u64::try_from(delay.as_millis()).unwrap_or(u64::MAX)
}

fn add_delay_utc_ms(base_utc_ms: i64, delay: Duration) -> Option<i64> {
    let delta = i64::try_from(delay.as_millis()).ok()?;
    base_utc_ms.checked_add(delta)
}

type TriggerCallback = Arc<dyn Fn() + Send + Sync>;

/// RAII guard that decrements `active_runs` on normal completion, panic unwind, or task abort.
pub(crate) struct ActiveRunGuard {
    metrics: Arc<NamedTimerMetrics>,
}

impl Drop for ActiveRunGuard {
    fn drop(&mut self) {
        self.metrics.active_runs.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Lock-free atomic execution telemetry for a registered named timer.
pub(crate) struct NamedTimerMetrics {
    last_run_utc_ms: AtomicI64,
    run_count: AtomicU64,
    skipped_count: AtomicU64,
    active_runs: AtomicUsize,
}

impl NamedTimerMetrics {
    pub(crate) fn new() -> Self {
        Self {
            last_run_utc_ms: AtomicI64::new(NO_NEXT_RUN),
            run_count: AtomicU64::new(0),
            skipped_count: AtomicU64::new(0),
            active_runs: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub(crate) fn start_run(self: &Arc<Self>) -> ActiveRunGuard {
        self.last_run_utc_ms
            .store(current_utc_ms(), Ordering::Release);
        self.run_count.fetch_add(1, Ordering::AcqRel);
        self.active_runs.fetch_add(1, Ordering::AcqRel);
        ActiveRunGuard {
            metrics: Arc::clone(self),
        }
    }

    #[inline]
    pub(crate) fn record_skip(&self) {
        self.skipped_count.fetch_add(1, Ordering::AcqRel);
    }

    #[inline]
    fn last_run_utc_ms(&self) -> Option<i64> {
        read_timestamp(&self.last_run_utc_ms)
    }

    #[inline]
    fn run_count(&self) -> u64 {
        self.run_count.load(Ordering::Acquire)
    }

    #[inline]
    fn skipped_count(&self) -> u64 {
        self.skipped_count.load(Ordering::Acquire)
    }

    #[inline]
    fn is_running(&self) -> bool {
        self.active_runs.load(Ordering::Acquire) > 0
    }
}

struct NamedTimerEntry {
    generation: u64,
    kind: NamedTimerKind,
    next_run_utc_ms: Arc<AtomicI64>,
    paused: Arc<AtomicBool>,
    metrics: Arc<NamedTimerMetrics>,
    in_flight: Arc<InFlightTracker>,
    trigger: TriggerCallback,
    abort: Option<AbortHandle>,
    subscription: Option<TimerSubscription>,
}

impl NamedTimerEntry {
    fn to_info(&self, name: String) -> NamedTimerInfo {
        NamedTimerInfo {
            name,
            kind: self.kind.clone(),
            next_run_utc_ms: read_timestamp(&self.next_run_utc_ms),
            paused: self.paused.load(Ordering::Acquire),
            last_run_utc_ms: self.metrics.last_run_utc_ms(),
            run_count: self.metrics.run_count(),
            skipped_count: self.metrics.skipped_count(),
            running: self.metrics.is_running(),
        }
    }
}

#[derive(Default)]
pub(crate) struct NamedTimerRegistry {
    next_generation: u64,
    entries: HashMap<String, NamedTimerEntry>,
}

fn cleanup_named_entry(entry: NamedTimerEntry) {
    entry.in_flight.close();
    if let Some(abort) = entry.abort {
        abort.abort();
    }
    drop(entry.subscription);
}

impl TimerService {
    pub(crate) fn cancel_all_named_timers(&self) {
        let entries: Vec<NamedTimerEntry> = {
            let mut reg = lock(&self.registry);
            if reg.entries.is_empty() {
                Vec::new()
            } else {
                reg.entries.drain().map(|(_, entry)| entry).collect()
            }
        };
        for entry in entries {
            cleanup_named_entry(entry);
        }
    }

    /// Register a named recurring UTC cron job in the O(1) registry.
    pub fn named_cron_cb<F>(
        &self,
        name: impl Into<String>,
        schedule: CronSchedule,
        policy: ConflictPolicy,
        callback: F,
    ) -> Result<TimerHandle, NamedTimerError>
    where
        F: Fn() + Send + Sync + 'static,
    {
        let metrics = Arc::new(NamedTimerMetrics::new());
        let timer_tracker = Arc::new(InFlightTracker::new());
        let metrics_cb = Arc::clone(&metrics);
        let dispatcher: TriggerCallback = Arc::new(move || {
            let _active_guard = metrics_cb.start_run();
            callback();
        });
        self.register_named_cron(
            name.into(),
            schedule,
            policy,
            metrics,
            timer_tracker,
            dispatcher,
        )
    }

    /// Register a named recurring async cron job in the O(1) registry, spawning each execution
    /// on `tokio` with the given [`OverlapPolicy`].
    pub fn named_cron_async<F, Fut>(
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
        let metrics = Arc::new(NamedTimerMetrics::new());
        let timer_tracker = Arc::new(InFlightTracker::new());
        let dispatcher: TriggerCallback = Arc::new(make_async_dispatcher(
            callback,
            overlap,
            Some(Arc::clone(&metrics)),
            Arc::clone(&timer_tracker),
            Arc::clone(&self.in_flight),
        ));
        self.register_named_cron(
            name.into(),
            schedule,
            policy,
            metrics,
            timer_tracker,
            dispatcher,
        )
    }

    fn register_named_cron(
        &self,
        name: String,
        schedule: CronSchedule,
        policy: ConflictPolicy,
        metrics: Arc<NamedTimerMetrics>,
        timer_tracker: Arc<InFlightTracker>,
        dispatcher: TriggerCallback,
    ) -> Result<TimerHandle, NamedTimerError> {
        let start_utc_ms = current_utc_ms();
        let initial_next_run = schedule.next_utc_millis_after(start_utc_ms);
        let kind = NamedTimerKind::Cron {
            expression: schedule.expression().to_owned(),
            utc_offset_secs: schedule.utc_offset_secs(),
        };
        let trigger = Arc::clone(&dispatcher);
        let (generation, next_run_atom, paused) = self.reserve_named_slot(
            name.clone(),
            kind,
            initial_next_run,
            policy,
            metrics,
            Arc::clone(&timer_tracker),
            move |_| trigger,
        )?;

        let abort = spawn_cron_task(
            self.scope.clone(),
            schedule,
            start_utc_ms,
            Some(next_run_atom),
            Arc::clone(&paused),
            None,
            move || dispatcher(),
        );
        self.finalize_named_slot(name, generation, paused, timer_tracker, abort)
    }

    /// Parse `expr` as a [`CronSchedule`] and register a named recurring UTC cron job.
    pub fn named_cron_expr_cb<F>(
        &self,
        name: impl Into<String>,
        expr: &str,
        policy: ConflictPolicy,
        callback: F,
    ) -> Result<TimerHandle, NamedTimerError>
    where
        F: Fn() + Send + Sync + 'static,
    {
        let schedule = CronSchedule::parse(expr)?;
        self.named_cron_cb(name, schedule, policy, callback)
    }

    /// Parse `expr` as a [`CronSchedule`] and register a named recurring async UTC cron job.
    pub fn named_cron_expr_async<F, Fut>(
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
        let schedule = CronSchedule::parse(expr)?;
        self.named_cron_async(name, schedule, policy, overlap, callback)
    }

    /// Parse `expr` with a validated fixed `utc_offset_secs` as a [`CronSchedule`] and register
    /// a named recurring cron job.
    pub fn named_cron_expr_with_offset_cb<F>(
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
        let schedule = CronSchedule::parse_with_offset(expr, utc_offset_secs)?;
        self.named_cron_cb(name, schedule, policy, callback)
    }

    /// Register a named recurring interval timer in the O(1) registry.
    pub fn named_interval_cb<F>(
        &self,
        name: impl Into<String>,
        delay: Duration,
        policy: ConflictPolicy,
        callback: F,
    ) -> Result<TimerHandle, NamedTimerError>
    where
        F: Fn() + Send + Sync + 'static,
    {
        let metrics = Arc::new(NamedTimerMetrics::new());
        let timer_tracker = Arc::new(InFlightTracker::new());
        let metrics_cb = Arc::clone(&metrics);
        let dispatcher: TriggerCallback = Arc::new(move || {
            let _active_guard = metrics_cb.start_run();
            callback();
        });
        self.register_named_interval(
            name.into(),
            delay,
            policy,
            metrics,
            timer_tracker,
            dispatcher,
        )
    }

    /// Register a named recurring async interval timer in the O(1) registry, spawning each
    /// execution on `tokio` with the given [`OverlapPolicy`].
    pub fn named_interval_async<F, Fut>(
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
        let metrics = Arc::new(NamedTimerMetrics::new());
        let timer_tracker = Arc::new(InFlightTracker::new());
        let dispatcher: TriggerCallback = Arc::new(make_async_dispatcher(
            callback,
            overlap,
            Some(Arc::clone(&metrics)),
            Arc::clone(&timer_tracker),
            Arc::clone(&self.in_flight),
        ));
        self.register_named_interval(
            name.into(),
            delay,
            policy,
            metrics,
            timer_tracker,
            dispatcher,
        )
    }

    fn register_named_interval(
        &self,
        name: String,
        delay: Duration,
        policy: ConflictPolicy,
        metrics: Arc<NamedTimerMetrics>,
        timer_tracker: Arc<InFlightTracker>,
        dispatcher: TriggerCallback,
    ) -> Result<TimerHandle, NamedTimerError> {
        let delay = normalize_interval_delay(delay);
        let delay_ms = duration_to_ms_u64(delay);
        let start_utc_ms = current_utc_ms();
        let initial_next_run = add_delay_utc_ms(start_utc_ms, delay);
        let kind = NamedTimerKind::Interval { delay_ms };
        let trigger = Arc::clone(&dispatcher);
        let (generation, next_run_atom, paused) = self.reserve_named_slot(
            name.clone(),
            kind,
            initial_next_run,
            policy,
            metrics,
            Arc::clone(&timer_tracker),
            move |_| trigger,
        )?;

        let scope = self.scope.clone();
        let paused_task = Arc::clone(&paused);
        let start = Instant::now() + delay;
        let join = tokio::spawn(async move {
            let mut ticker = tokio::time::interval_at(start, delay);
            let mut scheduled_ms = initial_next_run;
            loop {
                ticker.tick().await;
                if scope.is_disposed() {
                    break;
                }
                let base = scheduled_ms
                    .map(|ms| current_utc_ms().max(ms))
                    .unwrap_or_else(current_utc_ms);
                scheduled_ms = add_delay_utc_ms(base, delay);
                next_run_atom.store(scheduled_ms.unwrap_or(NO_NEXT_RUN), Ordering::Release);
                if !paused_task.load(Ordering::Acquire) {
                    dispatcher();
                }
            }
        });

        self.finalize_named_slot(name, generation, paused, timer_tracker, join.abort_handle())
    }

    /// Register a named one-shot timeout timer in the O(1) registry.
    ///
    /// Once the timeout fires, its registry entry and scope disposer are automatically removed.
    pub fn named_timeout_cb<F>(
        &self,
        name: impl Into<String>,
        delay: Duration,
        policy: ConflictPolicy,
        callback: F,
    ) -> Result<TimerHandle, NamedTimerError>
    where
        F: FnOnce() + Send + 'static,
    {
        let name = name.into();
        let delay_ms = duration_to_ms_u64(delay);
        let initial_next_run = add_delay_utc_ms(current_utc_ms(), delay);
        let kind = NamedTimerKind::Timeout { delay_ms };
        let metrics = Arc::new(NamedTimerMetrics::new());
        let timer_tracker = Arc::new(InFlightTracker::new());
        let cb = Arc::new(Mutex::new(Some(callback)));

        let reg_trigger = Arc::clone(&self.registry);
        let scope_trigger = self.scope.clone();
        let name_trigger = name.clone();
        let cb_trigger = Arc::clone(&cb);
        let metrics_trigger = Arc::clone(&metrics);
        let (generation, _next_run_atom, paused) = self.reserve_named_slot(
            name.clone(),
            kind,
            initial_next_run,
            policy,
            Arc::clone(&metrics),
            Arc::clone(&timer_tracker),
            move |generation| {
                Arc::new(move || {
                    let removed = {
                        let mut reg = lock(&reg_trigger);
                        if let Some(entry) = reg.entries.get(&name_trigger)
                            && entry.generation == generation
                        {
                            reg.entries.remove(&name_trigger)
                        } else {
                            None
                        }
                    };
                    if let Some(entry) = removed {
                        cleanup_named_entry(entry);
                    }
                    if scope_trigger.is_disposed() {
                        return;
                    }
                    if let Some(f) = lock(&cb_trigger).take() {
                        let _active_guard = metrics_trigger.start_run();
                        f();
                    }
                })
            },
        )?;

        let scope = self.scope.clone();
        let paused_task = Arc::clone(&paused);
        let reg_task = Arc::clone(&self.registry);
        let name_task = name.clone();
        let deadline = Instant::now() + delay;
        let join = tokio::spawn(async move {
            tokio::time::sleep_until(deadline).await;
            let removed = {
                let mut reg = lock(&reg_task);
                if let Some(entry) = reg.entries.get(&name_task)
                    && entry.generation == generation
                {
                    reg.entries.remove(&name_task)
                } else {
                    None
                }
            };
            drop(removed);
            if scope.is_disposed() || paused_task.load(Ordering::Acquire) {
                return;
            }
            if let Some(f) = lock(&cb).take() {
                let _active_guard = metrics.start_run();
                f();
            }
        });

        self.finalize_named_slot(name, generation, paused, timer_tracker, join.abort_handle())
    }

    /// Returns `true` if a named timer with `name` is currently active in O(1) time.
    pub fn has_named_timer(&self, name: &str) -> bool {
        lock(&self.registry).entries.contains_key(name)
    }

    /// Looks up metadata for an active named timer in O(1) time.
    pub fn get_named_timer(&self, name: &str) -> Option<NamedTimerInfo> {
        let reg = lock(&self.registry);
        reg.entries
            .get(name)
            .map(|entry| entry.to_info(name.to_owned()))
    }

    /// Returns the next scheduled UTC execution time (in Unix epoch milliseconds)
    /// for `name` in O(1) time.
    pub fn next_run_utc_ms(&self, name: &str) -> Option<i64> {
        let reg = lock(&self.registry);
        let entry = reg.entries.get(name)?;
        read_timestamp(&entry.next_run_utc_ms)
    }

    /// Immediately invokes the callback for an active named timer in O(1) time.
    ///
    /// Returns `false` if the owning [`cordis_core::Fiber`] has been disposed or no active
    /// timer with `name` exists.
    ///
    /// - The registry lock is released before invoking the callback to prevent deadlocks
    ///   when callbacks inspect or mutate the registry (e.g. `get_named_timer` or
    ///   `cancel_named_timer`).
    /// - Triggering a paused recurring timer fires immediately on demand without unpausing
    ///   its schedule.
    /// - Triggering a one-shot timeout removes its registry entry, aborts its sleep task,
    ///   and removes its scope disposer before invoking the callback so it never double-fires.
    pub fn trigger_named_timer(&self, name: &str) -> bool {
        if self.scope.is_disposed() {
            return false;
        }
        let trigger = {
            let reg = lock(&self.registry);
            reg.entries
                .get(name)
                .map(|entry| Arc::clone(&entry.trigger))
        };
        if let Some(trigger) = trigger {
            trigger();
            true
        } else {
            false
        }
    }

    /// Pauses an active named timer in O(1) time without removing its registration.
    /// Returns `true` if a timer with `name` existed.
    pub fn pause_named_timer(&self, name: &str) -> bool {
        let reg = lock(&self.registry);
        if let Some(entry) = reg.entries.get(name) {
            entry.paused.store(true, Ordering::Release);
            true
        } else {
            false
        }
    }

    /// Resumes an active named timer in O(1) time so subsequent ticks fire normally.
    /// Returns `true` if a timer with `name` existed.
    pub fn resume_named_timer(&self, name: &str) -> bool {
        let reg = lock(&self.registry);
        if let Some(entry) = reg.entries.get(name) {
            entry.paused.store(false, Ordering::Release);
            true
        } else {
            false
        }
    }

    /// Returns `Some(paused)` for an active named timer in O(1) time, or `None` if not found.
    pub fn is_named_timer_paused(&self, name: &str) -> Option<bool> {
        let reg = lock(&self.registry);
        reg.entries
            .get(name)
            .map(|entry| entry.paused.load(Ordering::Acquire))
    }

    /// Cancels an active named timer in O(1) time, aborting its task and removing its
    /// scope disposer. Returns `true` if a timer with `name` existed.
    pub fn cancel_named_timer(&self, name: &str) -> bool {
        let removed = lock(&self.registry).entries.remove(name);
        if let Some(entry) = removed {
            cleanup_named_entry(entry);
            true
        } else {
            false
        }
    }

    /// Returns the number of currently active named timers in O(1) time.
    pub fn named_timer_count(&self) -> usize {
        lock(&self.registry).entries.len()
    }

    /// Returns metadata snapshots for all currently active named timers.
    pub fn list_named_timers(&self) -> Vec<NamedTimerInfo> {
        let reg = lock(&self.registry);
        reg.entries
            .iter()
            .map(|(name, entry)| entry.to_info(name.clone()))
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn reserve_named_slot(
        &self,
        name: String,
        kind: NamedTimerKind,
        initial_next_run_ms: Option<i64>,
        policy: ConflictPolicy,
        metrics: Arc<NamedTimerMetrics>,
        in_flight: Arc<InFlightTracker>,
        make_trigger: impl FnOnce(u64) -> TriggerCallback,
    ) -> Result<(u64, Arc<AtomicI64>, Arc<AtomicBool>), NamedTimerError> {
        if name.is_empty() {
            return Err(NamedTimerError::EmptyName);
        }
        if self.scope.is_disposed() {
            return Err(NamedTimerError::Disposed);
        }

        let (generation, next_run_atom, paused, old_entry) = {
            let mut reg = lock(&self.registry);
            if self.scope.is_disposed() {
                return Err(NamedTimerError::Disposed);
            }
            if reg.entries.contains_key(&name) && policy == ConflictPolicy::Reject {
                return Err(NamedTimerError::AlreadyExists(name));
            }
            reg.next_generation = match reg.next_generation.wrapping_add(1) {
                0 => 1,
                next => next,
            };
            let generation = reg.next_generation;
            let next_run_atom =
                Arc::new(AtomicI64::new(initial_next_run_ms.unwrap_or(NO_NEXT_RUN)));
            let paused = Arc::new(AtomicBool::new(false));
            let trigger = make_trigger(generation);
            let old_entry = reg.entries.insert(
                name,
                NamedTimerEntry {
                    generation,
                    kind,
                    next_run_utc_ms: Arc::clone(&next_run_atom),
                    paused: Arc::clone(&paused),
                    metrics,
                    in_flight,
                    trigger,
                    abort: None,
                    subscription: None,
                },
            );
            (generation, next_run_atom, paused, old_entry)
        };

        if let Some(old) = old_entry {
            cleanup_named_entry(old);
        }

        Ok((generation, next_run_atom, paused))
    }

    fn finalize_named_slot(
        &self,
        name: String,
        generation: u64,
        paused: Arc<AtomicBool>,
        timer_tracker: Arc<InFlightTracker>,
        abort: AbortHandle,
    ) -> Result<TimerHandle, NamedTimerError> {
        let reg_dispose = Arc::clone(&self.registry);
        let name_dispose = name.clone();
        let abort_dispose = abort.clone();
        let tracker_dispose = Arc::clone(&timer_tracker);
        let subscription = self.scope.on_abort(move || {
            tracker_dispose.close();
            abort_dispose.abort();
            let removed = {
                let mut reg = lock(&reg_dispose);
                if let Some(entry) = reg.entries.get(&name_dispose)
                    && entry.generation == generation
                {
                    reg.entries.remove(&name_dispose)
                } else {
                    None
                }
            };
            if let Some(entry) = removed {
                cleanup_named_entry(entry);
            }
        });

        let Some(subscription) = subscription else {
            timer_tracker.close();
            let removed = {
                let mut reg = lock(&self.registry);
                if let Some(entry) = reg.entries.get(&name)
                    && entry.generation == generation
                {
                    reg.entries.remove(&name)
                } else {
                    None
                }
            };
            drop(removed);
            abort.abort();
            return Err(NamedTimerError::Disposed);
        };

        let drop_sub = {
            let mut reg = lock(&self.registry);
            if let Some(entry) = reg.entries.get_mut(&name)
                && entry.generation == generation
            {
                entry.abort = Some(abort.clone());
                entry.subscription = Some(subscription);
                None
            } else {
                Some(subscription)
            }
        };

        if let Some(subscription) = drop_sub {
            timer_tracker.close();
            abort.abort();
            drop(subscription);
            return Ok(TimerHandle::with_pause_and_tracker(
                paused,
                timer_tracker,
                || {},
            ));
        }

        let reg_handle = Arc::clone(&self.registry);
        Ok(TimerHandle::with_pause_and_tracker(
            paused,
            timer_tracker,
            move || {
                let removed = {
                    let mut reg = lock(&reg_handle);
                    if let Some(entry) = reg.entries.get(&name)
                        && entry.generation == generation
                    {
                        reg.entries.remove(&name)
                    } else {
                        None
                    }
                };
                if let Some(entry) = removed {
                    cleanup_named_entry(entry);
                }
            },
        ))
    }
}
