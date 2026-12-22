use super::routing::{SyncContextMethodFn, build_sync_context_routed_service};
use crate::abi::{
    CancelTimerRequest, CancelTimerResponse, ConflictPolicy, GetNamedTimerResponse,
    ListNamedTimersResponse, NamedTimerInfo, NamedTimerKind, NamedTimerRequest,
    PauseNamedTimerResponse, ResumeNamedTimerResponse, SERVICE_TIMER, ScheduleCronRequest,
    ScheduleNamedTimerRequest, ScheduleTimerRequest, ScheduleTimerResponse, WasmEventEnvelope,
    decode_postcard, encode_postcard,
};
use crate::host::{WasmEvent, WasmRpcCallerContext, WasmRpcService};
use crate::limits::DEFAULT_MAX_GLOBAL_ACTIVE_TIMERS;
use cordis_core::{AbortSubscription, Context, Scoped};
use cordis_timer::{
    CronSchedule, NamedTimerInfo as HostNamedTimerInfo, NamedTimerKind as HostNamedTimerKind,
    TimerHandle, TimerService,
};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct OwnedTimer {
    owner_id: Option<u64>,
    name: Option<String>,
    scoped_registry_name: Option<String>,
    handle: Option<TimerHandle>,
    _abort_sub: Option<AbortSubscription>,
}

#[derive(Default)]
struct TimerRegistryInner {
    by_id: HashMap<u64, OwnedTimer>,
    by_owner: HashMap<u64, HashSet<u64>>,
    named_by_owner: HashMap<Option<u64>, HashMap<String, u64>>,
}

struct TimerRegistryState {
    next_id: AtomicU64,
    max_global_timers: usize,
    inner: Mutex<TimerRegistryInner>,
}

struct NamedTimeoutCleanupGuard {
    state: Arc<TimerRegistryState>,
    timer_id: u64,
    armed: bool,
}

impl NamedTimeoutCleanupGuard {
    fn new(state: Arc<TimerRegistryState>, timer_id: u64) -> Self {
        Self {
            state,
            timer_id,
            armed: true,
        }
    }

    fn finish(&mut self) {
        if self.armed {
            self.armed = false;
            self.state.remove_fired(self.timer_id);
        }
    }
}

impl Drop for NamedTimeoutCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            self.state.remove_fired(self.timer_id);
        }
    }
}

fn map_named_timer_kind(kind: HostNamedTimerKind) -> NamedTimerKind {
    match kind {
        HostNamedTimerKind::Timeout { delay_ms } => NamedTimerKind::Timeout { delay_ms },
        HostNamedTimerKind::Interval { delay_ms } => NamedTimerKind::Interval { delay_ms },
        HostNamedTimerKind::Cron {
            expression,
            utc_offset_secs,
        } => NamedTimerKind::Cron {
            expression,
            utc_offset_secs,
        },
    }
}

fn map_named_timer_info(
    plugin_name: String,
    timer_id: u64,
    host_info: HostNamedTimerInfo,
) -> NamedTimerInfo {
    NamedTimerInfo {
        name: plugin_name,
        timer_id,
        kind: map_named_timer_kind(host_info.kind),
        next_run_utc_ms: host_info.next_run_utc_ms,
        paused: host_info.paused,
        last_run_utc_ms: host_info.last_run_utc_ms,
        run_count: host_info.run_count,
        skipped_count: host_info.skipped_count,
        running: host_info.running,
    }
}

impl TimerRegistryInner {
    fn detach_owner_id(&mut self, owner_id: u64, timer_id: u64) {
        let empty = if let Some(set) = self.by_owner.get_mut(&owner_id) {
            set.remove(&timer_id);
            set.is_empty()
        } else {
            false
        };
        if empty {
            self.by_owner.remove(&owner_id);
        }
    }

    fn detach_named_entry(&mut self, owner_id: Option<u64>, name: &str, timer_id: u64) {
        let empty = if let Some(map) = self.named_by_owner.get_mut(&owner_id) {
            if map.get(name).copied() == Some(timer_id) {
                map.remove(name);
            }
            map.is_empty()
        } else {
            false
        };
        if empty {
            self.named_by_owner.remove(&owner_id);
        }
    }

    fn remove_entry_by_id(&mut self, timer_id: u64) -> Option<OwnedTimer> {
        let entry = self.by_id.remove(&timer_id)?;
        if let Some(oid) = entry.owner_id {
            self.detach_owner_id(oid, timer_id);
        }
        if let Some(ref name) = entry.name {
            self.detach_named_entry(entry.owner_id, name, timer_id);
        }
        Some(entry)
    }
}

impl TimerRegistryState {
    fn new(max_global_timers: usize) -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            max_global_timers,
            inner: Mutex::new(TimerRegistryInner::default()),
        })
    }

    fn reserve(&self, caller: &WasmRpcCallerContext) -> Result<u64, String> {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if guard.by_id.len() >= self.max_global_timers {
            return Err(format!(
                "timer limit exceeded: global max {} active timers reached",
                self.max_global_timers
            ));
        }
        let owner_id = caller.owner_id();
        if let Some(oid) = owner_id {
            let owned = guard.by_owner.get(&oid).map_or(0, HashSet::len);
            if owned >= caller.max_active_timers() {
                return Err(format!(
                    "timer limit exceeded: max {} active timers allowed per plugin",
                    caller.max_active_timers()
                ));
            }
        }
        let timer_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        guard.by_id.insert(
            timer_id,
            OwnedTimer {
                owner_id,
                name: None,
                scoped_registry_name: None,
                handle: None,
                _abort_sub: None,
            },
        );
        if let Some(oid) = owner_id {
            guard.by_owner.entry(oid).or_default().insert(timer_id);
        }
        Ok(timer_id)
    }

    fn reserve_named(
        &self,
        caller: &WasmRpcCallerContext,
        name: String,
        policy: ConflictPolicy,
    ) -> Result<(u64, String, Option<OwnedTimer>), String> {
        let owner_id = caller.owner_id();
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let existing_id = guard
            .named_by_owner
            .get(&owner_id)
            .and_then(|map| map.get(&name))
            .copied();

        let replaced_entry = if let Some(old_id) = existing_id {
            match policy {
                ConflictPolicy::Reject => {
                    return Err(format!("named timer '{name}' already exists"));
                }
                ConflictPolicy::Replace => guard.remove_entry_by_id(old_id),
            }
        } else {
            if guard.by_id.len() >= self.max_global_timers {
                return Err(format!(
                    "timer limit exceeded: global max {} active timers reached",
                    self.max_global_timers
                ));
            }
            if let Some(oid) = owner_id {
                let owned = guard.by_owner.get(&oid).map_or(0, HashSet::len);
                if owned >= caller.max_active_timers() {
                    return Err(format!(
                        "timer limit exceeded: max {} active timers allowed per plugin",
                        caller.max_active_timers()
                    ));
                }
            }
            None
        };

        let timer_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let scoped_registry_name = format!("w:{timer_id}");
        guard.by_id.insert(
            timer_id,
            OwnedTimer {
                owner_id,
                name: Some(name.clone()),
                scoped_registry_name: Some(scoped_registry_name.clone()),
                handle: None,
                _abort_sub: None,
            },
        );
        if let Some(oid) = owner_id {
            guard.by_owner.entry(oid).or_default().insert(timer_id);
        }
        guard
            .named_by_owner
            .entry(owner_id)
            .or_default()
            .insert(name, timer_id);
        Ok((timer_id, scoped_registry_name, replaced_entry))
    }

    fn attach_handle(
        &self,
        timer_id: u64,
        handle: TimerHandle,
        abort_sub: Option<AbortSubscription>,
    ) {
        let disposed_early = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = guard.by_id.get_mut(&timer_id) {
                entry.handle = Some(handle);
                entry._abort_sub = abort_sub;
                None
            } else {
                Some((handle, abort_sub))
            }
        };
        if let Some((handle, abort_sub)) = disposed_early {
            drop(abort_sub);
            handle.dispose();
        }
    }

    fn remove_fired(&self, timer_id: u64) {
        let removed = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            guard.remove_entry_by_id(timer_id)
        };
        drop(removed);
    }

    fn lookup_named(&self, caller: &WasmRpcCallerContext, name: &str) -> Option<(u64, String)> {
        let owner_id = caller.owner_id();
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let timer_id = *guard.named_by_owner.get(&owner_id)?.get(name)?;
        let scoped = guard
            .by_id
            .get(&timer_id)?
            .scoped_registry_name
            .as_ref()?
            .clone();
        Some((timer_id, scoped))
    }

    fn list_named_entries(&self, caller: &WasmRpcCallerContext) -> Vec<(String, u64, String)> {
        let owner_id = caller.owner_id();
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let Some(map) = guard.named_by_owner.get(&owner_id) else {
            return Vec::new();
        };
        map.iter()
            .filter_map(|(name, &timer_id)| {
                let scoped = guard
                    .by_id
                    .get(&timer_id)?
                    .scoped_registry_name
                    .as_ref()?
                    .clone();
                Some((name.clone(), timer_id, scoped))
            })
            .collect()
    }

    fn prune_if_attached(&self, timer_id: u64) {
        let removed = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if guard
                .by_id
                .get(&timer_id)
                .is_some_and(|entry| entry.handle.is_some())
            {
                guard.remove_entry_by_id(timer_id)
            } else {
                None
            }
        };
        drop(removed);
    }

    fn cancel_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        timer_id: u64,
    ) -> Result<bool, String> {
        let removed = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            let Some(entry) = guard.by_id.get(&timer_id) else {
                return Ok(false);
            };
            if caller.owner_id().is_some() && entry.owner_id != caller.owner_id() {
                return Err(format!(
                    "permission denied: timer {timer_id} is owned by another plugin"
                ));
            }
            guard.remove_entry_by_id(timer_id)
        };
        if let Some(entry) = removed {
            if let Some(handle) = entry.handle {
                handle.dispose();
            }
            drop(entry._abort_sub);
        }
        Ok(true)
    }

    fn cancel_named_for_caller(&self, caller: &WasmRpcCallerContext, name: &str) -> bool {
        let owner_id = caller.owner_id();
        let removed = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            let Some(timer_id) = guard
                .named_by_owner
                .get(&owner_id)
                .and_then(|map| map.get(name))
                .copied()
            else {
                return false;
            };
            guard.remove_entry_by_id(timer_id)
        };
        let Some(entry) = removed else {
            return false;
        };
        if let Some(handle) = entry.handle {
            handle.dispose();
        }
        drop(entry._abort_sub);
        true
    }

    fn clear_all(&self) {
        let entries = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            guard.by_owner.clear();
            guard.named_by_owner.clear();
            std::mem::take(&mut guard.by_id)
        };
        drop(entries);
    }
}

fn scoped_timer_for_caller(
    base_timer: &Arc<TimerService>,
    bridge_ctx: &Context,
    caller: &WasmRpcCallerContext,
) -> TimerService {
    if let Some(caller_ctx) = caller.ctx() {
        let scoped = Scoped::new(
            Arc::clone(base_timer),
            bridge_ctx.clone(),
            caller_ctx.clone(),
            caller_ctx.clone(),
        );
        TimerService::from_scoped(&scoped)
    } else {
        (**base_timer).clone()
    }
}

fn subscribe_caller_abort(
    state: &Arc<TimerRegistryState>,
    caller: &WasmRpcCallerContext,
    timer_id: u64,
) -> Option<AbortSubscription> {
    let caller_ctx = caller.ctx()?;
    let state_abort = Arc::clone(state);
    Some(caller_ctx.fiber().signal().on_abort_scoped(move || {
        state_abort.remove_fired(timer_id);
    }))
}

#[derive(Clone)]
struct TimerBridgeCore {
    ctx: Context,
    base_timer: Arc<TimerService>,
    state: Arc<TimerRegistryState>,
}

impl TimerBridgeCore {
    fn schedule(
        &self,
        caller: &WasmRpcCallerContext,
        req: ScheduleTimerRequest,
    ) -> Result<u64, String> {
        let timer = scoped_timer_for_caller(&self.base_timer, &self.ctx, caller);
        if timer.is_disposed() {
            return Err("timer scope has been disposed".to_owned());
        }
        caller.check_event_capability(&req.event_name)?;
        let next_hops = caller.next_event_hops(&req.event_name)?;
        if req.repeat && req.delay_ms < caller.min_timer_interval_ms() {
            return Err(format!(
                "timer interval {}ms is below minimum allowed {}ms",
                req.delay_ms,
                caller.min_timer_interval_ms()
            ));
        }
        let timer_id = self.state.reserve(caller)?;

        let delay = Duration::from_millis(req.delay_ms);
        let handle = if req.repeat {
            let envelope = WasmEventEnvelope {
                event_name: req.event_name,
                payload: req.payload,
                hops: next_hops,
            };
            let ctx = self.ctx.clone();
            timer.interval_cb(delay, move || {
                let _ = ctx.events().emit::<WasmEvent>(&envelope);
            })
        } else {
            let state_cleanup = Arc::clone(&self.state);
            let event_name = req.event_name;
            let event_payload = req.payload;
            let ctx = self.ctx.clone();
            timer.timeout_cb(delay, move || {
                state_cleanup.remove_fired(timer_id);
                let envelope = WasmEventEnvelope {
                    event_name,
                    payload: event_payload,
                    hops: next_hops,
                };
                let _ = ctx.events().emit::<WasmEvent>(&envelope);
            })
        };
        let abort_sub = subscribe_caller_abort(&self.state, caller, timer_id);
        self.state.attach_handle(timer_id, handle, abort_sub);
        Ok(timer_id)
    }

    fn cancel(&self, caller: &WasmRpcCallerContext, timer_id: u64) -> Result<bool, String> {
        self.state.cancel_for_caller(caller, timer_id)
    }

    fn schedule_cron(
        &self,
        caller: &WasmRpcCallerContext,
        req: ScheduleCronRequest,
    ) -> Result<u64, String> {
        let timer = scoped_timer_for_caller(&self.base_timer, &self.ctx, caller);
        if timer.is_disposed() {
            return Err("timer scope has been disposed".to_owned());
        }
        caller.check_event_capability(&req.event_name)?;
        let next_hops = caller.next_event_hops(&req.event_name)?;
        let schedule = CronSchedule::parse_with_offset(&req.expression, req.utc_offset_secs)
            .map_err(|err| format!("invalid cron expression: {err}"))?;
        let timer_id = self.state.reserve(caller)?;

        let envelope = WasmEventEnvelope {
            event_name: req.event_name,
            payload: req.payload,
            hops: next_hops,
        };
        let ctx = self.ctx.clone();
        let handle = timer.cron_cb(&schedule, move || {
            let _ = ctx.events().emit::<WasmEvent>(&envelope);
        });
        let abort_sub = subscribe_caller_abort(&self.state, caller, timer_id);
        self.state.attach_handle(timer_id, handle, abort_sub);
        Ok(timer_id)
    }

    fn schedule_named(
        &self,
        caller: &WasmRpcCallerContext,
        req: ScheduleNamedTimerRequest,
    ) -> Result<u64, String> {
        if req.name.is_empty() {
            return Err("timer name must not be empty".to_owned());
        }
        let timer = scoped_timer_for_caller(&self.base_timer, &self.ctx, caller);
        if timer.is_disposed() {
            return Err("timer scope has been disposed".to_owned());
        }
        caller.check_event_capability(&req.event_name)?;
        let next_hops = caller.next_event_hops(&req.event_name)?;

        enum ParsedSchedule {
            Timeout(Duration),
            Interval(Duration),
            Cron(CronSchedule),
        }

        let parsed = match req.kind {
            NamedTimerKind::Timeout { delay_ms } => {
                ParsedSchedule::Timeout(Duration::from_millis(delay_ms))
            }
            NamedTimerKind::Interval { delay_ms } => {
                if delay_ms < caller.min_timer_interval_ms() {
                    return Err(format!(
                        "timer interval {}ms is below minimum allowed {}ms",
                        delay_ms,
                        caller.min_timer_interval_ms()
                    ));
                }
                ParsedSchedule::Interval(Duration::from_millis(delay_ms))
            }
            NamedTimerKind::Cron {
                expression,
                utc_offset_secs,
            } => {
                let schedule = CronSchedule::parse_with_offset(&expression, utc_offset_secs)
                    .map_err(|err| format!("invalid cron expression: {err}"))?;
                ParsedSchedule::Cron(schedule)
            }
        };

        let (timer_id, scoped_name, replaced_entry) =
            self.state.reserve_named(caller, req.name, req.policy)?;
        if let Some(old_entry) = replaced_entry {
            if let Some(old_handle) = old_entry.handle {
                old_handle.dispose();
            }
            drop(old_entry._abort_sub);
        }

        let result = match parsed {
            ParsedSchedule::Timeout(delay) => {
                let mut cleanup_guard =
                    NamedTimeoutCleanupGuard::new(Arc::clone(&self.state), timer_id);
                let event_name = req.event_name;
                let event_payload = req.payload;
                let ctx = self.ctx.clone();
                timer.named_timeout_cb(
                    scoped_name,
                    delay,
                    cordis_timer::ConflictPolicy::Replace,
                    move || {
                        cleanup_guard.finish();
                        let envelope = WasmEventEnvelope {
                            event_name,
                            payload: event_payload,
                            hops: next_hops,
                        };
                        let _ = ctx.events().emit::<WasmEvent>(&envelope);
                    },
                )
            }
            ParsedSchedule::Interval(delay) => {
                let envelope = WasmEventEnvelope {
                    event_name: req.event_name,
                    payload: req.payload,
                    hops: next_hops,
                };
                let ctx = self.ctx.clone();
                timer.named_interval_cb(
                    scoped_name,
                    delay,
                    cordis_timer::ConflictPolicy::Replace,
                    move || {
                        let _ = ctx.events().emit::<WasmEvent>(&envelope);
                    },
                )
            }
            ParsedSchedule::Cron(schedule) => {
                let envelope = WasmEventEnvelope {
                    event_name: req.event_name,
                    payload: req.payload,
                    hops: next_hops,
                };
                let ctx = self.ctx.clone();
                timer.named_cron_cb(
                    scoped_name,
                    schedule,
                    cordis_timer::ConflictPolicy::Replace,
                    move || {
                        let _ = ctx.events().emit::<WasmEvent>(&envelope);
                    },
                )
            }
        };

        match result {
            Ok(handle) => {
                let abort_sub = subscribe_caller_abort(&self.state, caller, timer_id);
                self.state.attach_handle(timer_id, handle, abort_sub);
                Ok(timer_id)
            }
            Err(err) => {
                self.state.remove_fired(timer_id);
                Err(err.to_string())
            }
        }
    }

    fn pause_named(&self, caller: &WasmRpcCallerContext, name: &str) -> Result<bool, String> {
        let paused = match self.state.lookup_named(caller, name) {
            Some((timer_id, scoped_name)) => {
                if self.base_timer.pause_named_timer(&scoped_name) {
                    true
                } else {
                    self.state.prune_if_attached(timer_id);
                    false
                }
            }
            None => false,
        };
        Ok(paused)
    }

    fn resume_named(&self, caller: &WasmRpcCallerContext, name: &str) -> Result<bool, String> {
        let resumed = match self.state.lookup_named(caller, name) {
            Some((timer_id, scoped_name)) => {
                if self.base_timer.resume_named_timer(&scoped_name) {
                    true
                } else {
                    self.state.prune_if_attached(timer_id);
                    false
                }
            }
            None => false,
        };
        Ok(resumed)
    }

    fn cancel_named(&self, caller: &WasmRpcCallerContext, name: &str) -> Result<bool, String> {
        Ok(self.state.cancel_named_for_caller(caller, name))
    }

    fn get_named(
        &self,
        caller: &WasmRpcCallerContext,
        name: String,
    ) -> Result<Option<NamedTimerInfo>, String> {
        let info = match self.state.lookup_named(caller, &name) {
            Some((timer_id, scoped_name)) => match self.base_timer.get_named_timer(&scoped_name) {
                Some(host_info) => Some(map_named_timer_info(name, timer_id, host_info)),
                None => {
                    self.state.prune_if_attached(timer_id);
                    None
                }
            },
            None => None,
        };
        Ok(info)
    }

    fn list_named(&self, caller: &WasmRpcCallerContext) -> Result<Vec<NamedTimerInfo>, String> {
        let entries = self.state.list_named_entries(caller);
        let mut timers = Vec::with_capacity(entries.len());
        for (name, timer_id, scoped_name) in entries {
            if let Some(host_info) = self.base_timer.get_named_timer(&scoped_name) {
                timers.push(map_named_timer_info(name, timer_id, host_info));
            } else {
                self.state.prune_if_attached(timer_id);
            }
        }
        timers.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(timers)
    }
}

/// Creates a pre-wired `timer` [`WasmRpcService`] bridge backed by [`cordis_timer::TimerService`].
///
/// Timers scheduled through this bridge are bound to `ctx`'s fiber and to each calling plugin's
/// `cordis-core` fiber: when either `ctx`'s fiber or the owning plugin fiber is disposed,
/// pending timeouts, intervals, cron jobs, and named timers are cancelled automatically.
///
/// Enforces:
/// - Caller deny-by-default `allowed_events` capability check on `event_name`
/// - Event hop-depth limit (`active_event_hops + 1 <= max_event_hops`) propagated on emitted events
/// - Per-plugin and global active timer quotas
/// - Minimum repeating timer interval (`min_timer_interval_ms`) to prevent 0ms interval DoS
/// - Caller ownership verification on `cancel` and strict per-plugin isolation for named timers
///
/// Supported methods:
/// - `"schedule"`: [`ScheduleTimerRequest`] -> [`ScheduleTimerResponse`]
/// - `"cancel"`: [`CancelTimerRequest`] -> [`CancelTimerResponse`]
/// - `"schedule_cron"`: [`ScheduleCronRequest`] -> [`ScheduleTimerResponse`]
/// - `"schedule_named"`: [`ScheduleNamedTimerRequest`] -> [`ScheduleTimerResponse`]
/// - `"pause_named"`: [`NamedTimerRequest`] -> [`PauseNamedTimerResponse`]
/// - `"resume_named"`: [`NamedTimerRequest`] -> [`ResumeNamedTimerResponse`]
/// - `"cancel_named"`: [`NamedTimerRequest`] -> [`CancelTimerResponse`]
/// - `"get_named"`: [`NamedTimerRequest`] -> [`GetNamedTimerResponse`]
/// - `"list_named"`: `()` -> [`ListNamedTimersResponse`]
pub fn timer_rpc_service(ctx: Context) -> WasmRpcService {
    timer_rpc_service_with_global_limit(ctx, DEFAULT_MAX_GLOBAL_ACTIVE_TIMERS)
}

/// Creates a pre-wired `timer` [`WasmRpcService`] bridge with an explicit global active timer cap.
pub fn timer_rpc_service_with_global_limit(
    ctx: Context,
    max_global_timers: usize,
) -> WasmRpcService {
    let state = TimerRegistryState::new(max_global_timers);
    let state_for_scope = Arc::clone(&state);
    ctx.fiber().signal().on_abort(move || {
        state_for_scope.clear_all();
    });

    let base_timer = Arc::new(TimerService::for_context(&ctx));
    let core = TimerBridgeCore {
        ctx,
        base_timer,
        state,
    };
    let mut routes: HashMap<&'static str, SyncContextMethodFn> = HashMap::with_capacity(9);

    {
        let core = core.clone();
        routes.insert(
            "schedule",
            Arc::new(move |caller, payload| {
                let req: ScheduleTimerRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                let timer_id = core.schedule(caller, req)?;
                encode_postcard(&ScheduleTimerResponse { timer_id }).map_err(|err| err.to_string())
            }),
        );
    }

    {
        let core = core.clone();
        routes.insert(
            "cancel",
            Arc::new(move |caller, payload| {
                let req: CancelTimerRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                let cancelled = core.cancel(caller, req.timer_id)?;
                encode_postcard(&CancelTimerResponse { cancelled }).map_err(|err| err.to_string())
            }),
        );
    }

    {
        let core = core.clone();
        routes.insert(
            "schedule_cron",
            Arc::new(move |caller, payload| {
                let req: ScheduleCronRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                let timer_id = core.schedule_cron(caller, req)?;
                encode_postcard(&ScheduleTimerResponse { timer_id }).map_err(|err| err.to_string())
            }),
        );
    }

    {
        let core = core.clone();
        routes.insert(
            "schedule_named",
            Arc::new(move |caller, payload| {
                let req: ScheduleNamedTimerRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                let timer_id = core.schedule_named(caller, req)?;
                encode_postcard(&ScheduleTimerResponse { timer_id }).map_err(|err| err.to_string())
            }),
        );
    }

    {
        let core = core.clone();
        routes.insert(
            "pause_named",
            Arc::new(move |caller, payload| {
                let req: NamedTimerRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                let paused = core.pause_named(caller, &req.name)?;
                encode_postcard(&PauseNamedTimerResponse { paused }).map_err(|err| err.to_string())
            }),
        );
    }

    {
        let core = core.clone();
        routes.insert(
            "resume_named",
            Arc::new(move |caller, payload| {
                let req: NamedTimerRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                let resumed = core.resume_named(caller, &req.name)?;
                encode_postcard(&ResumeNamedTimerResponse { resumed })
                    .map_err(|err| err.to_string())
            }),
        );
    }

    {
        let core = core.clone();
        routes.insert(
            "cancel_named",
            Arc::new(move |caller, payload| {
                let req: NamedTimerRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                let cancelled = core.cancel_named(caller, &req.name)?;
                encode_postcard(&CancelTimerResponse { cancelled }).map_err(|err| err.to_string())
            }),
        );
    }

    {
        let core = core.clone();
        routes.insert(
            "get_named",
            Arc::new(move |caller, payload| {
                let req: NamedTimerRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                let info = core.get_named(caller, req.name)?;
                encode_postcard(&GetNamedTimerResponse { info }).map_err(|err| err.to_string())
            }),
        );
    }

    {
        let core = core.clone();
        routes.insert(
            "list_named",
            Arc::new(move |caller, payload| {
                decode_postcard::<()>(&payload).map_err(|err| err.to_string())?;
                let timers = core.list_named(caller)?;
                encode_postcard(&ListNamedTimersResponse { timers }).map_err(|err| err.to_string())
            }),
        );
    }

    let c1 = core.clone();
    let c2 = core.clone();
    let c3 = core.clone();
    let c4 = core.clone();
    let c5 = core.clone();
    let c6 = core.clone();
    let c7 = core.clone();
    let c8 = core.clone();
    let c9 = core;

    build_sync_context_routed_service(SERVICE_TIMER, routes).with_typed_timer(
        move |caller, req| c1.schedule(caller, req),
        move |caller, timer_id| c2.cancel(caller, timer_id),
        move |caller, req| c3.schedule_cron(caller, req),
        move |caller, req| c4.schedule_named(caller, req),
        move |caller, name| c5.pause_named(caller, name),
        move |caller, name| c6.resume_named(caller, name),
        move |caller, name| c7.cancel_named(caller, name),
        move |caller, name| c8.get_named(caller, name),
        move |caller| c9.list_named(caller),
    )
}
