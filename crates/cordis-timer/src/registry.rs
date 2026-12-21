use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::task::AbortHandle;
use tokio::time::Instant;

use crate::cron::CronSchedule;
use crate::lock::lock;
use crate::service::{
    NO_NEXT_RUN, TimerHandle, TimerService, current_utc_ms, make_async_dispatcher,
    normalize_interval_delay, spawn_cron_task,
};
use crate::{
    CancellationScope, ConflictPolicy, NamedTimerError, NamedTimerInfo, NamedTimerKind,
    OverlapPolicy,
};

fn read_next_run(atom: &AtomicI64) -> Option<i64> {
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

struct NamedTimerEntry {
    generation: u64,
    kind: NamedTimerKind,
    next_run_utc_ms: Arc<AtomicI64>,
    paused: Arc<AtomicBool>,
    abort: Option<AbortHandle>,
    disposer_id: Option<u64>,
}

#[derive(Default)]
pub(crate) struct NamedTimerRegistry {
    next_generation: u64,
    entries: HashMap<String, NamedTimerEntry>,
}

fn cleanup_named_entry(scope: &CancellationScope, entry: NamedTimerEntry) {
    if let Some(abort) = entry.abort {
        abort.abort();
    }
    if let Some(id) = entry.disposer_id {
        scope.remove_disposer(id);
    }
}

impl TimerService {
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
        let name = name.into();
        let start_utc_ms = current_utc_ms();
        let initial_next_run = schedule.next_utc_millis_after(start_utc_ms);
        let kind = NamedTimerKind::Cron {
            expression: schedule.expression().to_owned(),
            utc_offset_secs: schedule.utc_offset_secs(),
        };
        let (generation, next_run_atom, paused) =
            self.reserve_named_slot(name.clone(), kind, initial_next_run, policy)?;

        let abort = spawn_cron_task(
            self.scope.clone(),
            schedule,
            start_utc_ms,
            Some(next_run_atom),
            Arc::clone(&paused),
            callback,
        );
        self.finalize_named_slot(name, generation, paused, abort)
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
        self.named_cron_cb(
            name,
            schedule,
            policy,
            make_async_dispatcher(callback, overlap),
        )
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
        let name = name.into();
        let delay = normalize_interval_delay(delay);
        let delay_ms = duration_to_ms_u64(delay);
        let start_utc_ms = current_utc_ms();
        let initial_next_run = add_delay_utc_ms(start_utc_ms, delay);
        let kind = NamedTimerKind::Interval { delay_ms };
        let (generation, next_run_atom, paused) =
            self.reserve_named_slot(name.clone(), kind, initial_next_run, policy)?;

        let cb = Arc::new(callback);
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
                    cb();
                }
            }
        });

        self.finalize_named_slot(name, generation, paused, join.abort_handle())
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
        self.named_interval_cb(
            name,
            delay,
            policy,
            make_async_dispatcher(callback, overlap),
        )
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
        let (generation, _next_run_atom, paused) =
            self.reserve_named_slot(name.clone(), kind, initial_next_run, policy)?;

        let cb = Arc::new(Mutex::new(Some(callback)));
        let scope = self.scope.clone();
        let paused_task = Arc::clone(&paused);
        let reg_task = Arc::clone(&self.registry);
        let name_task = name.clone();
        let deadline = Instant::now() + delay;
        let join = tokio::spawn(async move {
            tokio::time::sleep_until(deadline).await;
            let disposer_id = {
                let mut reg = lock(&reg_task);
                if let Some(entry) = reg.entries.get(&name_task)
                    && entry.generation == generation
                {
                    reg.entries.remove(&name_task).and_then(|e| e.disposer_id)
                } else {
                    None
                }
            };
            if let Some(id) = disposer_id {
                scope.remove_disposer(id);
            }
            if scope.is_disposed() || paused_task.load(Ordering::Acquire) {
                return;
            }
            if let Some(f) = lock(&cb).take() {
                f();
            }
        });

        self.finalize_named_slot(name, generation, paused, join.abort_handle())
    }

    /// Returns `true` if a named timer with `name` is currently active in O(1) time.
    pub fn has_named_timer(&self, name: &str) -> bool {
        lock(&self.registry).entries.contains_key(name)
    }

    /// Looks up metadata for an active named timer in O(1) time.
    pub fn get_named_timer(&self, name: &str) -> Option<NamedTimerInfo> {
        let reg = lock(&self.registry);
        let entry = reg.entries.get(name)?;
        Some(NamedTimerInfo {
            name: name.to_owned(),
            kind: entry.kind.clone(),
            next_run_utc_ms: read_next_run(&entry.next_run_utc_ms),
            paused: entry.paused.load(Ordering::Acquire),
        })
    }

    /// Returns the next scheduled UTC execution time (in Unix epoch milliseconds)
    /// for `name` in O(1) time.
    pub fn next_run_utc_ms(&self, name: &str) -> Option<i64> {
        let reg = lock(&self.registry);
        let entry = reg.entries.get(name)?;
        read_next_run(&entry.next_run_utc_ms)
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
            cleanup_named_entry(&self.scope, entry);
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
            .map(|(name, entry)| NamedTimerInfo {
                name: name.clone(),
                kind: entry.kind.clone(),
                next_run_utc_ms: read_next_run(&entry.next_run_utc_ms),
                paused: entry.paused.load(Ordering::Acquire),
            })
            .collect()
    }

    fn reserve_named_slot(
        &self,
        name: String,
        kind: NamedTimerKind,
        initial_next_run_ms: Option<i64>,
        policy: ConflictPolicy,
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
            let old_entry = reg.entries.insert(
                name,
                NamedTimerEntry {
                    generation,
                    kind,
                    next_run_utc_ms: Arc::clone(&next_run_atom),
                    paused: Arc::clone(&paused),
                    abort: None,
                    disposer_id: None,
                },
            );
            (generation, next_run_atom, paused, old_entry)
        };

        if let Some(old) = old_entry {
            cleanup_named_entry(&self.scope, old);
        }

        Ok((generation, next_run_atom, paused))
    }

    fn finalize_named_slot(
        &self,
        name: String,
        generation: u64,
        paused: Arc<AtomicBool>,
        abort: AbortHandle,
    ) -> Result<TimerHandle, NamedTimerError> {
        let reg_dispose = Arc::clone(&self.registry);
        let name_dispose = name.clone();
        let abort_dispose = abort.clone();
        let disposer_id = self.scope.on_dispose(move || {
            abort_dispose.abort();
            let mut reg = lock(&reg_dispose);
            if let Some(entry) = reg.entries.get(&name_dispose)
                && entry.generation == generation
            {
                reg.entries.remove(&name_dispose);
            }
        });

        let Some(disposer_id) = disposer_id else {
            let mut reg = lock(&self.registry);
            if let Some(entry) = reg.entries.get(&name)
                && entry.generation == generation
            {
                reg.entries.remove(&name);
            }
            drop(reg);
            abort.abort();
            return Err(NamedTimerError::Disposed);
        };

        let still_active = {
            let mut reg = lock(&self.registry);
            if let Some(entry) = reg.entries.get_mut(&name)
                && entry.generation == generation
            {
                entry.abort = Some(abort.clone());
                entry.disposer_id = Some(disposer_id);
                true
            } else {
                false
            }
        };

        if !still_active {
            abort.abort();
            self.scope.remove_disposer(disposer_id);
            return Ok(TimerHandle::with_pause(paused, || {}));
        }

        let reg_handle = Arc::clone(&self.registry);
        let scope_handle = self.scope.clone();
        Ok(TimerHandle::with_pause(paused, move || {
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
                cleanup_named_entry(&scope_handle, entry);
            }
        }))
    }
}
