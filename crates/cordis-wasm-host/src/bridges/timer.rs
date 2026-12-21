use super::routing::{ContextMethodFn, build_context_routed_service};
use crate::abi::{
    CancelTimerRequest, CancelTimerResponse, SERVICE_TIMER, ScheduleTimerRequest,
    ScheduleTimerResponse, WasmEventEnvelope, decode_postcard, encode_postcard,
};
use crate::host::{WasmEvent, WasmRpcCallerContext, WasmRpcService};
use crate::limits::DEFAULT_MAX_GLOBAL_ACTIVE_TIMERS;
use cordis_core::{Context, EffectOutput};
use cordis_timer::{CancellationScope, TimerHandle, TimerService};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct OwnedTimer {
    owner_id: Option<u64>,
    handle: Option<TimerHandle>,
}

#[derive(Default)]
struct TimerRegistryInner {
    by_id: HashMap<u64, OwnedTimer>,
    by_owner: HashMap<u64, HashSet<u64>>,
    hooked_owners: HashSet<u64>,
}

struct TimerRegistryState {
    next_id: AtomicU64,
    max_global_timers: usize,
    inner: Mutex<TimerRegistryInner>,
}

impl TimerRegistryState {
    fn new(max_global_timers: usize) -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            max_global_timers,
            inner: Mutex::new(TimerRegistryInner::default()),
        })
    }

    fn ensure_owner_teardown(
        self: &Arc<Self>,
        caller: &WasmRpcCallerContext,
    ) -> Result<(), String> {
        let (Some(owner_id), Some(ctx)) = (caller.owner_id(), caller.ctx()) else {
            return Ok(());
        };
        let needs_hook = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            guard.hooked_owners.insert(owner_id)
        };
        if !needs_hook {
            return Ok(());
        }
        let state = Arc::clone(self);
        if let Err(err) = ctx.effect(
            move || {
                let state = Arc::clone(&state);
                Ok(EffectOutput::sync(move || {
                    state.cancel_owner(owner_id);
                    Ok(())
                }))
            },
            Some("wasm:timer:owner"),
        ) {
            self.inner
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .hooked_owners
                .remove(&owner_id);
            return Err(format!(
                "failed to bind timer cleanup to plugin fiber: {err}"
            ));
        }
        Ok(())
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
                handle: None,
            },
        );
        if let Some(oid) = owner_id {
            guard.by_owner.entry(oid).or_default().insert(timer_id);
        }
        Ok(timer_id)
    }

    fn attach_handle(&self, timer_id: u64, handle: TimerHandle) {
        let disposed_early = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = guard.by_id.get_mut(&timer_id) {
                entry.handle = Some(handle);
                None
            } else {
                Some(handle)
            }
        };
        if let Some(handle) = disposed_early {
            handle.dispose();
        }
    }

    fn remove_fired(&self, timer_id: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = guard.by_id.remove(&timer_id)
            && let Some(oid) = entry.owner_id
        {
            let empty = if let Some(set) = guard.by_owner.get_mut(&oid) {
                set.remove(&timer_id);
                set.is_empty()
            } else {
                false
            };
            if empty {
                guard.by_owner.remove(&oid);
            }
        }
    }

    fn cancel_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        timer_id: u64,
    ) -> Result<bool, String> {
        let handle = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            let Some(entry) = guard.by_id.get(&timer_id) else {
                return Ok(false);
            };
            if caller.owner_id().is_some() && entry.owner_id != caller.owner_id() {
                return Err(format!(
                    "permission denied: timer {timer_id} is owned by another plugin"
                ));
            }
            let entry = guard.by_id.remove(&timer_id).expect("timer present");
            if let Some(oid) = entry.owner_id {
                let empty = if let Some(set) = guard.by_owner.get_mut(&oid) {
                    set.remove(&timer_id);
                    set.is_empty()
                } else {
                    false
                };
                if empty {
                    guard.by_owner.remove(&oid);
                }
            }
            entry.handle
        };
        if let Some(handle) = handle {
            handle.dispose();
        }
        Ok(true)
    }

    fn cancel_owner(&self, owner_id: u64) {
        let handles: Vec<TimerHandle> = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            guard.hooked_owners.remove(&owner_id);
            let Some(ids) = guard.by_owner.remove(&owner_id) else {
                return;
            };
            ids.into_iter()
                .filter_map(|id| guard.by_id.remove(&id).and_then(|entry| entry.handle))
                .collect()
        };
        for handle in handles {
            handle.dispose();
        }
    }

    fn clear_all(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.by_id.clear();
        guard.by_owner.clear();
        guard.hooked_owners.clear();
    }
}

/// Creates a pre-wired `timer` [`WasmRpcService`] bridge backed by [`cordis_timer::TimerService`].
///
/// Timers scheduled through this bridge are bound to `scope` and to each calling plugin's
/// `cordis-core` fiber: when either `scope.dispose()` or the owning plugin fiber is disposed,
/// pending timeouts and intervals are cancelled automatically.
///
/// Enforces:
/// - Caller deny-by-default `allowed_events` capability check on `event_name`
/// - Event hop-depth limit (`active_event_hops + 1 <= max_event_hops`) propagated on emitted events
/// - Per-plugin and global active timer quotas
/// - Minimum repeating timer interval (`min_timer_interval_ms`) to prevent 0ms interval DoS
/// - Caller ownership verification on `cancel`
///
/// Supported methods:
/// - `"schedule"`: [`ScheduleTimerRequest`] -> [`ScheduleTimerResponse`]
/// - `"cancel"`: [`CancelTimerRequest`] -> [`CancelTimerResponse`]
pub fn timer_rpc_service(scope: CancellationScope, ctx: Context) -> WasmRpcService {
    timer_rpc_service_with_global_limit(scope, ctx, DEFAULT_MAX_GLOBAL_ACTIVE_TIMERS)
}

/// Creates a pre-wired `timer` [`WasmRpcService`] bridge with an explicit global active timer cap.
pub fn timer_rpc_service_with_global_limit(
    scope: CancellationScope,
    ctx: Context,
    max_global_timers: usize,
) -> WasmRpcService {
    let state = TimerRegistryState::new(max_global_timers);
    let state_for_scope = Arc::clone(&state);
    scope.on_dispose(move || {
        state_for_scope.clear_all();
    });

    let timer = Arc::new(TimerService::new(scope));
    let mut routes: HashMap<&'static str, ContextMethodFn> = HashMap::with_capacity(2);

    {
        let timer = Arc::clone(&timer);
        let state = Arc::clone(&state);
        let ctx = ctx.clone();
        routes.insert(
            "schedule",
            Arc::new(move |caller, payload| {
                let timer = Arc::clone(&timer);
                let state = Arc::clone(&state);
                let ctx = ctx.clone();
                let caller = caller.clone();
                Box::pin(async move {
                    let req: ScheduleTimerRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    if timer.scope().is_disposed() {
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
                    state.ensure_owner_teardown(&caller)?;
                    let timer_id = state.reserve(&caller)?;

                    let delay = Duration::from_millis(req.delay_ms);
                    let handle = if req.repeat {
                        let event_name = req.event_name;
                        let event_payload = req.payload;
                        timer.interval_cb(delay, move || {
                            let envelope = WasmEventEnvelope {
                                event_name: event_name.clone(),
                                payload: event_payload.clone(),
                                hops: next_hops,
                            };
                            let _ = ctx.events().emit::<WasmEvent>(&envelope);
                        })
                    } else {
                        let state_cleanup = Arc::clone(&state);
                        let event_name = req.event_name;
                        let event_payload = req.payload;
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
                    state.attach_handle(timer_id, handle);
                    encode_postcard(&ScheduleTimerResponse { timer_id })
                        .map_err(|err| err.to_string())
                })
            }),
        );
    }

    {
        let state = Arc::clone(&state);
        routes.insert(
            "cancel",
            Arc::new(move |caller, payload| {
                let state = Arc::clone(&state);
                let caller = caller.clone();
                Box::pin(async move {
                    let req: CancelTimerRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    let cancelled = state.cancel_for_caller(&caller, req.timer_id)?;
                    encode_postcard(&CancelTimerResponse { cancelled })
                        .map_err(|err| err.to_string())
                })
            }),
        );
    }

    build_context_routed_service(SERVICE_TIMER, routes)
}
