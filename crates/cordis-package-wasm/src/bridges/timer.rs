use super::encode_rpc_bounded;
use crate::wire::services::SERVICE_TIMER;
use crate::wire::services::timer::{
  CancelTimerRequest, CancelTimerResponse, ConflictPolicy, GetNamedTimerResponse, ListNamedTimersResponse, NamedTimerInfo, NamedTimerKind, NamedTimerRequest, PauseNamedTimerResponse,
  ResumeNamedTimerResponse, ScheduleCronRequest, ScheduleNamedTimerRequest, ScheduleTimerRequest, ScheduleTimerResponse,
};
use crate::{WasmEvent, WasmEventEnvelope, WasmRpcCallerContext, WasmRpcService};
use cordis_core::Context;
use cordis_core::lock::lock;
use cordis_timer::{CronSchedule, TimerHandle, TimerService};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const ANON_CRON_PREFIX: &str = "__anon_cron_";

fn is_reserved_name_for_caller(caller: &WasmRpcCallerContext, name: &str) -> bool {
  !caller.is_host() && name.starts_with(ANON_CRON_PREFIX)
}

fn is_owned_by_caller(caller: &WasmRpcCallerContext, owner: Option<u64>) -> bool {
  caller.is_host() || owner == caller.owner_id()
}

fn check_timer_quota(state: &TimerBridgeState, caller: &WasmRpcCallerContext) -> Result<(), String> {
  if state.handles.count(caller.owner_id()) >= caller.max_active_timers() {
    return Err(format!("active timer limit exceeded (max {})", caller.max_active_timers()));
  }
  Ok(())
}

fn try_commit_timeout_phase(timeout_phase: Option<&Arc<AtomicU8>>) -> bool {
  timeout_phase.is_none_or(|p| p.compare_exchange(PHASE_REGISTERING, PHASE_REGISTERED, Ordering::AcqRel, Ordering::Acquire).is_ok())
}

fn now_utc_ms() -> i64 {
  cordis_core::now_epoch_ms() as i64
}

struct TimerEvent {
  root: Context,
  ev: String,
  data: Arc<[u8]>,
}

fn schedule_oneshot_timeout(
  svc: &TimerService, owner_ctx: &Context, delay: Duration, state: &Arc<Mutex<TimerBridgeState>>, id: u64, event: TimerEvent, paused: Option<Arc<AtomicBool>>,
) -> (TimerHandle, Option<Arc<AtomicU8>>) {
  let phase = Arc::new(AtomicU8::new(PHASE_REGISTERING));
  let cleanup = TimeoutCleanupGuard { state: Arc::clone(state), id, phase: Arc::clone(&phase) };
  let h = svc.after_in(owner_ctx, delay, async move {
    drop(cleanup);
    if paused.as_ref().is_none_or(|p| !p.load(Ordering::Acquire)) {
      emit_wasm_event(&event.root, &event.ev, &event.data);
    }
  });
  (h, Some(phase))
}

async fn run_repeating_timer_tick(root: Context, ev: Arc<str>, data: Arc<[u8]>, paused: Arc<AtomicBool>, metrics: Arc<Mutex<NamedMetrics>>, next_run: impl Fn(i64) -> Option<i64>) {
  let now = now_utc_ms();
  if paused.load(Ordering::Acquire) {
    let mut m = lock(&metrics);
    m.skipped_count = m.skipped_count.saturating_add(1);
    m.next_run_utc_ms = next_run(now);
    return;
  }
  lock(&metrics).running = true;
  emit_wasm_event(&root, &ev, &data);
  let mut m = lock(&metrics);
  m.running = false;
  m.run_count = m.run_count.saturating_add(1);
  m.last_run_utc_ms = Some(now);
  m.next_run_utc_ms = next_run(now_utc_ms());
}

fn validate_delay_ms(delay_ms: u64, min_ms: u64) -> Result<Duration, String> {
  if delay_ms < min_ms {
    return Err(format!("timer delay {delay_ms}ms is below minimum allowed {min_ms}ms"));
  }
  let delay = Duration::from_millis(delay_ms);
  if delay_ms > super::MAX_DURATION_MS || Instant::now().checked_add(delay).is_none() {
    return Err(format!("timer delay {delay_ms}ms exceeds maximum allowed {}ms", super::MAX_DURATION_MS));
  }
  Ok(delay)
}

#[derive(Default)]
struct NamedMetrics {
  next_run_utc_ms: Option<i64>,
  last_run_utc_ms: Option<i64>,
  run_count: u64,
  skipped_count: u64,
  running: bool,
}

struct NamedEntry {
  timer_id: u64,
  owner: Option<u64>,
  kind: NamedTimerKind,
  paused: Arc<AtomicBool>,
  metrics: Arc<Mutex<NamedMetrics>>,
}

impl NamedEntry {
  fn to_info(&self, name: &str) -> NamedTimerInfo {
    let m = lock(&self.metrics);
    NamedTimerInfo {
      name: name.to_owned(),
      timer_id: self.timer_id,
      kind: self.kind.clone(),
      next_run_utc_ms: m.next_run_utc_ms,
      paused: self.paused.load(Ordering::Acquire),
      last_run_utc_ms: m.last_run_utc_ms,
      run_count: m.run_count,
      skipped_count: m.skipped_count,
      running: m.running,
    }
  }
}

struct TimerEntry {
  name: Option<String>,
  handle: TimerHandle,
  timeout_phase: Option<Arc<AtomicU8>>,
}

#[derive(Default)]
struct TimerBridgeState {
  handles: super::OwnedBridgeTable<TimerEntry>,
  named: BTreeMap<String, NamedEntry>,
}

impl TimerBridgeState {
  fn accessible_named(&self, name: &str, caller: &WasmRpcCallerContext) -> Option<&NamedEntry> {
    self.named.get(name).filter(|e| is_owned_by_caller(caller, e.owner))
  }

  fn insert_handle(&mut self, id: u64, owner: Option<u64>, name: Option<String>, handle: TimerHandle, timeout_phase: Option<Arc<AtomicU8>>) {
    self.handles.insert(id, owner, TimerEntry { name, handle, timeout_phase });
  }

  fn remove_handle(&mut self, id: u64) -> Option<super::OwnedBridgeEntry<TimerEntry>> {
    let entry = self.handles.remove(id)?;
    if let Some(ref name) = entry.value.name
      && self.named.get(name).is_some_and(|n| n.timer_id == id)
    {
      self.named.remove(name);
    }
    Some(entry)
  }
}

const PHASE_REGISTERING: u8 = 0;
const PHASE_REGISTERED: u8 = 1;
const PHASE_DROPPED_EARLY: u8 = 2;
const PHASE_SUPPRESSED: u8 = 3;

struct TimeoutCleanupGuard {
  state: Arc<Mutex<TimerBridgeState>>,
  id: u64,
  phase: Arc<AtomicU8>,
}

impl Drop for TimeoutCleanupGuard {
  fn drop(&mut self) {
    if self.phase.compare_exchange(PHASE_REGISTERING, PHASE_DROPPED_EARLY, Ordering::AcqRel, Ordering::Acquire).is_err() && self.phase.load(Ordering::Acquire) == PHASE_REGISTERED {
      let removed = lock(&self.state).remove_handle(self.id);
      if let Some(entry) = removed {
        let _ = entry.into_value_and_detach();
      }
    }
  }
}

fn register_timer_cleanup(ctx: Option<&Context>, state: &Arc<Mutex<TimerBridgeState>>, id: u64) -> Result<(), String> {
  super::register_bridge_cleanup(ctx, state, id, "timer:handle", "timer", |g| &mut g.handles, TimerBridgeState::remove_handle, |e| e.handle.dispose())
}

fn emit_wasm_event(root: &Context, ev: &str, data: &Arc<[u8]>) {
  let _ = root.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: ev.to_owned(), payload: Arc::clone(data), hops: 1 });
}

pub const MAX_NAMED_TIMER_NAME_BYTES: usize = 256;

fn validate_timer_name(name: &str) -> Result<(), String> {
  if name.is_empty() {
    return Err("timer name must not be empty".to_owned());
  }
  if name.len() > MAX_NAMED_TIMER_NAME_BYTES {
    return Err(format!("timer name ({} bytes) exceeds maximum allowed ({MAX_NAMED_TIMER_NAME_BYTES} bytes)", name.len()));
  }
  Ok(())
}

#[allow(clippy::too_many_arguments)]
fn commit_timer_handle(
  mut g: std::sync::MutexGuard<'_, TimerBridgeState>, state: &Arc<Mutex<TimerBridgeState>>, caller: &WasmRpcCallerContext, id: u64, named: Option<(String, NamedEntry)>, handle: TimerHandle,
  timeout_phase: Option<Arc<AtomicU8>>, old_removed: Option<super::OwnedBridgeEntry<TimerEntry>>, max_bytes: usize,
) -> Result<Vec<u8>, String> {
  let inserted = try_commit_timeout_phase(timeout_phase.as_ref());
  if inserted {
    let name = named.as_ref().map(|(n, _)| n.clone());
    g.insert_handle(id, caller.owner_id(), name, handle, timeout_phase);
    if let Some((n, entry)) = named {
      g.named.insert(n, entry);
    }
  }
  drop(g);
  if let Some(old) = old_removed {
    old.into_value_and_detach().handle.dispose();
  }
  if inserted {
    register_timer_cleanup(caller.ctx(), state, id)?;
  }
  encode_rpc_bounded(&ScheduleTimerResponse { timer_id: id }, max_bytes)
}

pub fn timer_rpc_service(root_ctx: Context) -> WasmRpcService {
  let svc = TimerService;
  let state: Arc<Mutex<TimerBridgeState>> = Arc::new(Mutex::new(TimerBridgeState::default()));
  let next_id = Arc::new(AtomicU64::new(1));

  WasmRpcService::new_sync_borrowed_with_context(SERVICE_TIMER, move |caller, method, payload| {
    let max_bytes = caller.max_payload_bytes();
    rpc_dispatch! {
      "timer", method, payload, max_bytes;
      "schedule" (req: ScheduleTimerRequest) => {
        caller.check_event_capability(&req.event_name)?;
        let delay = validate_delay_ms(req.delay_ms, caller.min_timer_interval_ms())?;
        let g = lock(&state);
        check_timer_quota(&g, caller)?;
        let (id, root, owner_ctx, data) = (next_id.fetch_add(1, Ordering::Relaxed), root_ctx.root(), caller.ctx().unwrap_or(&root_ctx), Arc::<[u8]>::from(req.payload));
        let (h, timeout_phase) = if req.repeat {
          let ev: Arc<str> = Arc::from(req.event_name);
          let h = svc.every_in(owner_ctx, delay, move || {
            let (root, ev, data) = (root.clone(), Arc::clone(&ev), Arc::clone(&data));
            async move { emit_wasm_event(&root, &ev, &data) }
          });
          (h, None)
        } else {
          schedule_oneshot_timeout(&svc, owner_ctx, delay, &state, id, TimerEvent { root, ev: req.event_name, data }, None)
        };
        commit_timer_handle(g, &state, caller, id, None, h, timeout_phase, None, max_bytes)
      },
      "cancel" (req: CancelTimerRequest) -> {
        let cancelled = super::remove_owned_entry(&state, req.timer_id, caller, |g| &g.handles, TimerBridgeState::remove_handle, |v| v.handle.dispose());
        Ok::<_, String>(CancelTimerResponse { cancelled })
      },
      "schedule_cron" (req: ScheduleCronRequest) => {
        caller.check_event_capability(&req.event_name)?;
        let sched = CronSchedule::parse_with_offset(&req.expression, req.utc_offset_secs).map_err(|e| e.to_string())?;
        let g = lock(&state);
        check_timer_quota(&g, caller)?;
        let (id, root, owner_ctx, ev, data) = (next_id.fetch_add(1, Ordering::Relaxed), root_ctx.root(), caller.ctx().unwrap_or(&root_ctx), Arc::<str>::from(req.event_name), Arc::<[u8]>::from(req.payload));
        let h = svc.cron_in(owner_ctx, sched, move || {
          let (root, ev, data) = (root.clone(), Arc::clone(&ev), Arc::clone(&data));
          async move { emit_wasm_event(&root, &ev, &data) }
        });
        commit_timer_handle(g, &state, caller, id, None, h, None, None, max_bytes)
      },
      "schedule_named" (req: ScheduleNamedTimerRequest) => {
        caller.check_event_capability(&req.event_name)?;
        validate_timer_name(&req.name)?;
        if is_reserved_name_for_caller(caller, &req.name) {
          return Err(format!("access denied: timer name {:?} is reserved", req.name));
        }
        let validated_kind = match &req.kind {
          NamedTimerKind::Timeout { delay_ms } => (Some(validate_delay_ms(*delay_ms, caller.min_timer_interval_ms())?), None, false),
          NamedTimerKind::Interval { delay_ms } => (Some(validate_delay_ms(*delay_ms, caller.min_timer_interval_ms())?), None, true),
          NamedTimerKind::Cron { expression, utc_offset_secs } => (None, Some(CronSchedule::parse_with_offset(expression, *utc_offset_secs).map_err(|e| e.to_string())?), false),
        };
        let mut g = lock(&state);
        let existing = g.named.get(&req.name).map(|e| (e.owner, e.timer_id));
        if let Some((existing_owner, _)) = existing {
          if !is_owned_by_caller(caller, existing_owner) {
            return Err(format!("access denied: named timer {:?} is owned by another caller", req.name));
          }
          if matches!(req.policy, ConflictPolicy::Reject) {
            return Err(format!("named timer '{}' already exists", req.name));
          }
        }
        if !existing.is_some_and(|(o, _)| o == caller.owner_id()) {
          check_timer_quota(&g, caller)?;
        }
        if let Some((_, old_id)) = existing
          && let Some(p) = g.handles.get(old_id).and_then(|e| e.timeout_phase.clone())
        {
          p.store(PHASE_SUPPRESSED, Ordering::Release);
        }
        let (id, root, owner_ctx, ev, data, name) = (next_id.fetch_add(1, Ordering::Relaxed), root_ctx.root(), caller.ctx().unwrap_or(&root_ctx), req.event_name, Arc::<[u8]>::from(req.payload), req.name);
        let paused = Arc::new(AtomicBool::new(false));
        let next_run = match &validated_kind {
          (Some(delay), None, _) => now_utc_ms().checked_add(delay.as_millis() as i64),
          (None, Some(sched), _) => sched.next_utc_millis_after(now_utc_ms()),
          _ => None,
        };
        let metrics = Arc::new(Mutex::new(NamedMetrics { next_run_utc_ms: next_run, ..NamedMetrics::default() }));
        let (handle, timeout_phase) = match validated_kind {
          (Some(delay), None, false) => schedule_oneshot_timeout(&svc, owner_ctx, delay, &state, id, TimerEvent { root, ev, data }, Some(Arc::clone(&paused))),
          (Some(delay), None, true) => {
            let (ev, paused_c, metrics_c, delay_ms) = (Arc::<str>::from(ev), Arc::clone(&paused), Arc::clone(&metrics), delay.as_millis() as i64);
            (svc.every_in(owner_ctx, delay, move || run_repeating_timer_tick(root.clone(), Arc::clone(&ev), Arc::clone(&data), Arc::clone(&paused_c), Arc::clone(&metrics_c), move |t| t.checked_add(delay_ms))), None)
          }
          (None, Some(sched), _) => {
            let (ev, paused_c, metrics_c, sched_c) = (Arc::<str>::from(ev), Arc::clone(&paused), Arc::clone(&metrics), sched.clone());
            (
              svc.cron_in(owner_ctx, sched, move || {
                let sched_c = sched_c.clone();
                run_repeating_timer_tick(root.clone(), Arc::clone(&ev), Arc::clone(&data), Arc::clone(&paused_c), Arc::clone(&metrics_c), move |t| sched_c.next_utc_millis_after(t))
              }),
              None,
            )
          }
          _ => unreachable!(),
        };
        let old_removed = existing.and_then(|(_, old_id)| g.remove_handle(old_id));
        let named = Some((name, NamedEntry { timer_id: id, owner: caller.owner_id(), kind: req.kind, paused, metrics }));
        commit_timer_handle(g, &state, caller, id, named, handle, timeout_phase, old_removed, max_bytes)
      },
      "cancel_named" | "pause_named" | "resume_named" | "get_named" (req: NamedTimerRequest) => {
        validate_timer_name(&req.name)?;
        let reserved = is_reserved_name_for_caller(caller, &req.name);
        match method {
          "cancel_named" => {
            let removed = (!reserved)
              .then(|| {
                let mut g = lock(&state);
                g.accessible_named(&req.name, caller).map(|e| e.timer_id).and_then(|id| g.remove_handle(id))
              })
              .flatten();
            let cancelled = removed.is_some_and(|old| {
              old.into_value_and_detach().handle.dispose();
              true
            });
            encode_rpc_bounded(&CancelTimerResponse { cancelled }, max_bytes)
          }
          "pause_named" => encode_rpc_bounded(&PauseNamedTimerResponse { paused: !reserved && lock(&state).accessible_named(&req.name, caller).is_some_and(|e| !e.paused.swap(true, Ordering::AcqRel)) }, max_bytes),
          "resume_named" => encode_rpc_bounded(&ResumeNamedTimerResponse { resumed: !reserved && lock(&state).accessible_named(&req.name, caller).is_some_and(|e| e.paused.swap(false, Ordering::AcqRel)) }, max_bytes),
          _ => encode_rpc_bounded(&GetNamedTimerResponse { info: (!reserved).then(|| lock(&state).accessible_named(&req.name, caller).map(|e| e.to_info(&req.name))).flatten() }, max_bytes),
        }
      },
      "list_named" (_req: ()) => {
        let g = lock(&state);
        let timers = g.named.iter().filter(|(_, e)| is_owned_by_caller(caller, e.owner)).map(|(name, e)| e.to_info(name)).collect();
        encode_rpc_bounded(&ListNamedTimersResponse { timers }, max_bytes)
      },
    }
  })
}
