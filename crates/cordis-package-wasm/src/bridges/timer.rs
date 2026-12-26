use super::encode_rpc_bounded;
use crate::wire::services::SERVICE_TIMER;
use crate::wire::services::timer::{
  ActiveTimerCountResponse, CancelTimerRequest, CancelTimerResponse, ConflictPolicy, GetNamedTimerResponse, GetTimerResponse, ListNamedTimersResponse, ListTimersResponse, NamedTimerInfo,
  NamedTimerKind, NamedTimerRequest, NextRunsRequest, NextRunsResponse, PauseNamedTimerResponse, PauseTimerResponse, ResumeNamedTimerResponse, ResumeTimerResponse, ScheduleCronRequest,
  ScheduleNamedTimerRequest, ScheduleTimerRequest, ScheduleTimerResponse, TimerIdRequest, TimerInfo, TriggerTimerResponse, WireTimerKind,
};
use crate::{WasmEvent, WasmEventEnvelope, WasmRpcCallerContext, WasmRpcService};
use cordis_core::Context;
use cordis_core::lock::lock;
use cordis_timer::{CronSchedule, TimerHandle, TimerKind, TimerService};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const ANON_CRON_PREFIX: &str = "__anon_cron_";
const MAX_NEXT_RUNS_COUNT: usize = 256;
const CRON_MIN_INTERVAL_SAMPLES: usize = 64;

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

const fn map_timer_kind(kind: TimerKind) -> WireTimerKind {
  match kind {
    TimerKind::After => WireTimerKind::After,
    TimerKind::Every => WireTimerKind::Every,
    TimerKind::Cron => WireTimerKind::Cron,
  }
}

struct TimerEvent {
  root: Context,
  ev: String,
  data: Arc<[u8]>,
  hops: u8,
  trigger_hops: Arc<AtomicU8>,
}

/// Optional pause/trigger gate used only for named one-shot `Timeout` timers so a paused
/// one-shot still expires and releases its handle/quota/name at its original deadline while
/// suppressing event emission (unless explicitly triggered on demand).
#[derive(Default)]
struct OneshotPauseGate {
  paused: AtomicBool,
  force_emit: AtomicBool,
}

fn effective_hops(base: u8, trigger_hops: &AtomicU8) -> u8 {
  let override_hops = trigger_hops.swap(0, Ordering::AcqRel);
  if override_hops > 0 { override_hops } else { base }
}

fn schedule_oneshot_timeout(
  svc: &TimerService, owner_ctx: &Context, delay: Duration, state: &Arc<Mutex<TimerBridgeState>>, id: u64, event: TimerEvent, gate: Option<Arc<OneshotPauseGate>>,
) -> (TimerHandle, Option<Arc<AtomicU8>>) {
  let phase = Arc::new(AtomicU8::new(PHASE_REGISTERING));
  let cleanup = TimeoutCleanupGuard { state: Arc::clone(state), id, phase: Arc::clone(&phase) };
  let h = svc.after_in(owner_ctx, delay, async move {
    drop(cleanup);
    let should_emit = gate.as_ref().is_none_or(|g| g.force_emit.swap(false, Ordering::AcqRel) || !g.paused.load(Ordering::Acquire));
    if should_emit {
      let hops = effective_hops(event.hops, &event.trigger_hops);
      emit_wasm_event(&event.root, &event.ev, &event.data, hops);
    }
  });
  (h, Some(phase))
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

fn validate_cron_min_interval(sched: &CronSchedule, min_ms: u64) -> Result<(), String> {
  if min_ms <= 1_000 {
    return Ok(());
  }
  let Some(mut prev) = sched.next_utc_secs_after(0) else {
    return Ok(());
  };
  for _ in 0..CRON_MIN_INTERVAL_SAMPLES {
    let Some(next) = sched.next_utc_secs_after(prev) else {
      break;
    };
    let gap_ms = u64::try_from(next.saturating_sub(prev)).unwrap_or(u64::MAX).saturating_mul(1_000);
    if gap_ms < min_ms {
      return Err(format!("cron schedule interval {gap_ms}ms is below minimum allowed {min_ms}ms"));
    }
    prev = next;
  }
  Ok(())
}

#[derive(Clone)]
struct TimerControl {
  handle: TimerHandle,
  oneshot_gate: Option<Arc<OneshotPauseGate>>,
  base_hops: u8,
  trigger_hops: Arc<AtomicU8>,
}

impl TimerControl {
  fn is_paused(&self) -> bool {
    match &self.oneshot_gate {
      Some(g) => self.handle.is_active() && g.paused.load(Ordering::Acquire),
      None => self.handle.is_paused(),
    }
  }

  fn pause(&self) -> bool {
    match &self.oneshot_gate {
      Some(g) => self.handle.is_active() && !g.paused.swap(true, Ordering::AcqRel),
      None => self.handle.pause(),
    }
  }

  fn resume(&self) -> bool {
    match &self.oneshot_gate {
      Some(g) => self.handle.is_active() && g.paused.swap(false, Ordering::AcqRel),
      None => self.handle.resume(),
    }
  }

  fn trigger(&self, caller_hops: u8) -> bool {
    self.trigger_hops.store(caller_hops.max(self.base_hops), Ordering::Release);
    let ok = if let Some(g) = &self.oneshot_gate {
      g.force_emit.store(true, Ordering::Release);
      if !self.handle.trigger() {
        g.force_emit.store(false, Ordering::Release);
        false
      } else {
        true
      }
    } else {
      self.handle.trigger()
    };
    if !ok {
      self.trigger_hops.store(0, Ordering::Release);
    }
    ok
  }
}

fn make_event_emitter(root: Context, event_name: String, data: Arc<[u8]>, hops: u8, trigger_hops: Arc<AtomicU8>) -> impl Fn() -> std::future::Ready<()> + Send + Sync + 'static {
  let ev: Arc<str> = Arc::from(event_name);
  move || {
    let h = effective_hops(hops, &trigger_hops);
    emit_wasm_event(&root, &ev, &data, h);
    std::future::ready(())
  }
}

struct NamedEntry {
  timer_id: u64,
  owner: Option<u64>,
  kind: NamedTimerKind,
  ctrl: TimerControl,
}

impl NamedEntry {
  fn to_info(&self, name: &str) -> NamedTimerInfo {
    let paused = self.ctrl.is_paused();
    NamedTimerInfo {
      name: name.to_owned(),
      timer_id: self.timer_id,
      kind: self.kind.clone(),
      next_run_utc_ms: if paused { None } else { self.ctrl.handle.next_run() },
      paused,
      last_run_utc_ms: self.ctrl.handle.previous_run(),
      run_count: self.ctrl.handle.runs(),
      skipped_count: 0,
      running: self.ctrl.handle.is_running(),
    }
  }
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum TimerScheduleParams {
  DelayMs(u64),
  Cron { expression: String, utc_offset_secs: i32 },
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct AnonTimerDedupKey {
  owner_id: Option<u64>,
  kind: WireTimerKind,
  schedule: TimerScheduleParams,
  event_name: String,
  payload: Arc<[u8]>,
}

struct TimerEntry {
  name: Option<String>,
  dedup_key: Option<AnonTimerDedupKey>,
  event_name: String,
  kind: WireTimerKind,
  ctrl: TimerControl,
  timeout_phase: Option<Arc<AtomicU8>>,
  last_triggered: Option<tokio::time::Instant>,
}

impl TimerEntry {
  fn next_runs(&self, count: usize) -> Vec<i64> {
    if self.ctrl.is_paused() { Vec::new() } else { self.ctrl.handle.next_runs(count) }
  }

  fn trigger_checked(&mut self, caller: &WasmRpcCallerContext) -> Result<bool, String> {
    let trigger_hops = caller.next_event_hops(&self.event_name)?;
    let min_ms = caller.min_timer_interval_ms();
    let now = tokio::time::Instant::now();
    if min_ms > 0
      && let Some(prev) = self.last_triggered
      && now.saturating_duration_since(prev) < Duration::from_millis(min_ms)
    {
      return Err(format!("timer trigger throttled: minimum interval is {min_ms}ms"));
    }
    let triggered = self.ctrl.trigger(trigger_hops);
    if triggered {
      self.last_triggered = Some(now);
    }
    Ok(triggered)
  }

  fn to_info(&self, timer_id: u64) -> TimerInfo {
    let paused = self.ctrl.is_paused();
    TimerInfo {
      timer_id,
      name: self.name.clone(),
      kind: self.ctrl.handle.kind().map_or(self.kind, map_timer_kind),
      active: self.ctrl.handle.is_active(),
      paused,
      running: self.ctrl.handle.is_running(),
      next_run_utc_ms: if paused { None } else { self.ctrl.handle.next_run() },
      previous_run_utc_ms: self.ctrl.handle.previous_run(),
      runs: self.ctrl.handle.runs(),
    }
  }
}

#[derive(Default)]
struct TimerBridgeState {
  handles: super::OwnedBridgeTable<TimerEntry>,
  named: BTreeMap<String, NamedEntry>,
  anon_dedup: HashMap<AnonTimerDedupKey, u64>,
}

impl TimerBridgeState {
  fn accessible_named(&self, name: &str, caller: &WasmRpcCallerContext) -> Option<&NamedEntry> {
    self.named.get(name).filter(|e| is_owned_by_caller(caller, e.owner))
  }

  fn accessible_handle(&self, id: u64, caller: &WasmRpcCallerContext) -> Option<&TimerEntry> {
    self.handles.get_entry(id).filter(|e| is_owned_by_caller(caller, e.owner)).map(|e| &e.value)
  }

  fn accessible_handle_mut(&mut self, id: u64, caller: &WasmRpcCallerContext) -> Option<&mut TimerEntry> {
    let owned = self.handles.get_entry(id).is_some_and(|e| is_owned_by_caller(caller, e.owner));
    owned.then(|| self.handles.get_mut(id)).flatten()
  }

  fn insert_handle(&mut self, id: u64, owner: Option<u64>, entry: TimerEntry) {
    if let Some(ref key) = entry.dedup_key {
      self.anon_dedup.entry(key.clone()).or_insert(id);
    }
    self.handles.insert(id, owner, entry);
  }

  fn remove_handle(&mut self, id: u64) -> Option<super::OwnedBridgeEntry<TimerEntry>> {
    let entry = self.handles.remove(id)?;
    if let Some(ref key) = entry.value.dedup_key
      && self.anon_dedup.get(key) == Some(&id)
    {
      self.anon_dedup.remove(key);
    }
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
  super::register_bridge_cleanup(super::BridgeCleanupTarget { ctx, state, id, label: "timer:handle", kind: "timer" }, |g| &mut g.handles, TimerBridgeState::remove_handle, |e| e.ctrl.handle.dispose())
}

fn emit_wasm_event(root: &Context, ev: &str, data: &Arc<[u8]>, hops: u8) {
  let _ = root.emit::<WasmEvent>(&WasmEventEnvelope { event_name: ev.to_owned(), payload: Arc::clone(data), hops });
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

struct PendingTimerCommit {
  id: u64,
  event_name: String,
  kind: WireTimerKind,
  dedup_key: Option<AnonTimerDedupKey>,
  named: Option<(String, NamedEntry)>,
  ctrl: TimerControl,
  timeout_phase: Option<Arc<AtomicU8>>,
  old_removed: Option<super::OwnedBridgeEntry<TimerEntry>>,
  encoded: Vec<u8>,
}

fn commit_timer_handle(mut g: std::sync::MutexGuard<'_, TimerBridgeState>, state: &Arc<Mutex<TimerBridgeState>>, caller: &WasmRpcCallerContext, commit: PendingTimerCommit) -> Result<Vec<u8>, String> {
  let PendingTimerCommit { id, event_name, kind, dedup_key, named, ctrl, timeout_phase, old_removed, encoded } = commit;
  let inserted = try_commit_timeout_phase(timeout_phase.as_ref());
  if inserted {
    let name = named.as_ref().map(|(n, _)| n.clone());
    g.insert_handle(id, caller.owner_id(), TimerEntry { name, dedup_key, event_name, kind, ctrl, timeout_phase, last_triggered: None });
    if let Some((n, entry)) = named {
      g.named.insert(n, entry);
    }
  }
  drop(g);
  if let Some(old) = old_removed {
    old.into_value_and_detach().ctrl.handle.dispose();
  }
  if inserted {
    register_timer_cleanup(caller.ctx(), state, id)?;
  }
  Ok(encoded)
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
        let hops = caller.next_event_hops(&req.event_name)?;
        let delay = validate_delay_ms(req.delay_ms, caller.min_timer_interval_ms())?;
        let kind = if req.repeat { WireTimerKind::Every } else { WireTimerKind::After };
        let data = Arc::<[u8]>::from(req.payload);
        let dedup_key = AnonTimerDedupKey { owner_id: caller.owner_id(), kind, schedule: TimerScheduleParams::DelayMs(req.delay_ms), event_name: req.event_name.clone(), payload: Arc::clone(&data) };
        let g = lock(&state);
        if caller.is_reapply()
          && let Some(&existing_id) = g.anon_dedup.get(&dedup_key)
        {
          drop(g);
          return encode_rpc_bounded(&ScheduleTimerResponse { timer_id: existing_id }, max_bytes);
        }
        check_timer_quota(&g, caller)?;
        let (id, root, owner_ctx) = (next_id.fetch_add(1, Ordering::Relaxed), root_ctx.root(), caller.ctx().unwrap_or(&root_ctx));
        let encoded = encode_rpc_bounded(&ScheduleTimerResponse { timer_id: id }, max_bytes)?;
        let trigger_hops = Arc::new(AtomicU8::new(0));
        let event_name = req.event_name.clone();
        let (handle, timeout_phase) = if req.repeat {
          (svc.every_in(owner_ctx, delay, make_event_emitter(root, req.event_name, data, hops, Arc::clone(&trigger_hops))), None)
        } else {
          schedule_oneshot_timeout(&svc, owner_ctx, delay, &state, id, TimerEvent { root, ev: req.event_name, data, hops, trigger_hops: Arc::clone(&trigger_hops) }, None)
        };
        commit_timer_handle(
          g,
          &state,
          caller,
          PendingTimerCommit {
            id,
            event_name,
            kind,
            dedup_key: Some(dedup_key),
            named: None,
            ctrl: TimerControl { handle, oneshot_gate: None, base_hops: hops, trigger_hops },
            timeout_phase,
            old_removed: None,
            encoded,
          },
        )
      },
      "cancel" (req: CancelTimerRequest) -> {
        let cancelled = super::remove_owned_entry(&state, req.timer_id, caller, |g| &g.handles, TimerBridgeState::remove_handle, |v| v.ctrl.handle.dispose());
        Ok::<_, String>(CancelTimerResponse { cancelled })
      },
      "pause" (req: TimerIdRequest) -> {
        let paused = lock(&state).accessible_handle(req.timer_id, caller).is_some_and(|e| e.ctrl.pause());
        Ok::<_, String>(PauseTimerResponse { paused })
      },
      "resume" (req: TimerIdRequest) -> {
        let resumed = lock(&state).accessible_handle(req.timer_id, caller).is_some_and(|e| e.ctrl.resume());
        Ok::<_, String>(ResumeTimerResponse { resumed })
      },
      "trigger" (req: TimerIdRequest) -> {
        let mut g = lock(&state);
        let triggered = match g.accessible_handle_mut(req.timer_id, caller) {
          Some(entry) => entry.trigger_checked(caller)?,
          None => false,
        };
        Ok::<_, String>(TriggerTimerResponse { triggered })
      },
      "get" (req: TimerIdRequest) -> {
        let info = lock(&state).accessible_handle(req.timer_id, caller).map(|e| e.to_info(req.timer_id));
        Ok::<_, String>(GetTimerResponse { info })
      },
      "list" (_req: ()) -> {
        let g = lock(&state);
        let mut timers: Vec<TimerInfo> = g.handles.iter().filter(|(_, e)| is_owned_by_caller(caller, e.owner)).map(|(id, e)| e.value.to_info(id)).collect();
        timers.sort_by_key(|t| t.timer_id);
        Ok::<_, String>(ListTimersResponse { timers })
      },
      "active_count" (_req: ()) -> {
        let g = lock(&state);
        let count = g.handles.iter().filter(|(_, e)| is_owned_by_caller(caller, e.owner) && e.value.ctrl.handle.is_active()).count() as u64;
        Ok::<_, String>(ActiveTimerCountResponse { count })
      },
      "next_runs" (req: NextRunsRequest) -> {
        let count = usize::try_from(req.count).unwrap_or(MAX_NEXT_RUNS_COUNT).min(MAX_NEXT_RUNS_COUNT);
        let timestamps_utc_ms = lock(&state).accessible_handle(req.timer_id, caller).map_or_else(Vec::new, |e| e.next_runs(count));
        Ok::<_, String>(NextRunsResponse { timestamps_utc_ms })
      },
      "schedule_cron" (req: ScheduleCronRequest) => {
        caller.check_event_capability(&req.event_name)?;
        let hops = caller.next_event_hops(&req.event_name)?;
        let sched = CronSchedule::parse_with_offset(&req.expression, req.utc_offset_secs).map_err(|e| e.to_string())?;
        validate_cron_min_interval(&sched, caller.min_timer_interval_ms())?;
        let data = Arc::<[u8]>::from(req.payload);
        let dedup_key = AnonTimerDedupKey {
          owner_id: caller.owner_id(),
          kind: WireTimerKind::Cron,
          schedule: TimerScheduleParams::Cron { expression: req.expression, utc_offset_secs: req.utc_offset_secs },
          event_name: req.event_name.clone(),
          payload: Arc::clone(&data),
        };
        let g = lock(&state);
        if caller.is_reapply()
          && let Some(&existing_id) = g.anon_dedup.get(&dedup_key)
        {
          drop(g);
          return encode_rpc_bounded(&ScheduleTimerResponse { timer_id: existing_id }, max_bytes);
        }
        check_timer_quota(&g, caller)?;
        let (id, root, owner_ctx) = (next_id.fetch_add(1, Ordering::Relaxed), root_ctx.root(), caller.ctx().unwrap_or(&root_ctx));
        let encoded = encode_rpc_bounded(&ScheduleTimerResponse { timer_id: id }, max_bytes)?;
        let trigger_hops = Arc::new(AtomicU8::new(0));
        let event_name = req.event_name.clone();
        let handle = svc.cron_in(owner_ctx, sched, make_event_emitter(root, req.event_name, data, hops, Arc::clone(&trigger_hops)));
        commit_timer_handle(
          g,
          &state,
          caller,
          PendingTimerCommit {
            id,
            event_name,
            kind: WireTimerKind::Cron,
            dedup_key: Some(dedup_key),
            named: None,
            ctrl: TimerControl { handle, oneshot_gate: None, base_hops: hops, trigger_hops },
            timeout_phase: None,
            old_removed: None,
            encoded,
          },
        )
      },
      "schedule_named" (req: ScheduleNamedTimerRequest) => {
        caller.check_event_capability(&req.event_name)?;
        let hops = caller.next_event_hops(&req.event_name)?;
        validate_timer_name(&req.name)?;
        if is_reserved_name_for_caller(caller, &req.name) {
          return Err(format!("access denied: timer name {:?} is reserved", req.name));
        }
        let validated_kind = match &req.kind {
          NamedTimerKind::Timeout { delay_ms } => (Some(validate_delay_ms(*delay_ms, caller.min_timer_interval_ms())?), None, false),
          NamedTimerKind::Interval { delay_ms } => (Some(validate_delay_ms(*delay_ms, caller.min_timer_interval_ms())?), None, true),
          NamedTimerKind::Cron { expression, utc_offset_secs } => {
            let sched = CronSchedule::parse_with_offset(expression, *utc_offset_secs).map_err(|e| e.to_string())?;
            validate_cron_min_interval(&sched, caller.min_timer_interval_ms())?;
            (None, Some(sched), false)
          }
        };
        let mut g = lock(&state);
        let existing = g.named.get(&req.name).map(|e| (e.owner, e.timer_id));
        if let Some((existing_owner, existing_id)) = existing {
          if !is_owned_by_caller(caller, existing_owner) {
            return Err(format!("access denied: named timer {:?} is owned by another caller", req.name));
          }
          if caller.is_reapply() {
            drop(g);
            return encode_rpc_bounded(&ScheduleTimerResponse { timer_id: existing_id }, max_bytes);
          }
          if matches!(req.policy, ConflictPolicy::Reject) {
            return Err(format!("named timer '{}' already exists", req.name));
          }
        }
        if !existing.is_some_and(|(o, _)| o == caller.owner_id()) {
          check_timer_quota(&g, caller)?;
        }
        let id = next_id.fetch_add(1, Ordering::Relaxed);
        let encoded = encode_rpc_bounded(&ScheduleTimerResponse { timer_id: id }, max_bytes)?;
        if let Some((_, old_id)) = existing
          && let Some(p) = g.handles.get(old_id).and_then(|e| e.timeout_phase.clone())
        {
          p.store(PHASE_SUPPRESSED, Ordering::Release);
        }
        let (root, owner_ctx, ev, data, name) = (root_ctx.root(), caller.ctx().unwrap_or(&root_ctx), req.event_name, Arc::<[u8]>::from(req.payload), req.name);
        let trigger_hops = Arc::new(AtomicU8::new(0));
        let event_name = ev.clone();
        let (wire_kind, handle, timeout_phase, oneshot_gate) = match validated_kind {
          (Some(delay), None, false) => {
            let gate = Arc::new(OneshotPauseGate::default());
            let (h, phase) =
              schedule_oneshot_timeout(&svc, owner_ctx, delay, &state, id, TimerEvent { root, ev, data, hops, trigger_hops: Arc::clone(&trigger_hops) }, Some(Arc::clone(&gate)));
            (WireTimerKind::After, h, phase, Some(gate))
          }
          (Some(delay), None, true) => (WireTimerKind::Every, svc.every_in(owner_ctx, delay, make_event_emitter(root, ev, data, hops, Arc::clone(&trigger_hops))), None, None),
          (None, Some(sched), _) => (WireTimerKind::Cron, svc.cron_in(owner_ctx, sched, make_event_emitter(root, ev, data, hops, Arc::clone(&trigger_hops))), None, None),
          _ => unreachable!(),
        };
        let old_removed = existing.and_then(|(_, old_id)| g.remove_handle(old_id));
        let ctrl = TimerControl { handle, oneshot_gate, base_hops: hops, trigger_hops };
        let named = Some((name, NamedEntry { timer_id: id, owner: caller.owner_id(), kind: req.kind, ctrl: ctrl.clone() }));
        commit_timer_handle(g, &state, caller, PendingTimerCommit { id, event_name, kind: wire_kind, dedup_key: None, named, ctrl, timeout_phase, old_removed, encoded })
      },
      "cancel_named" | "pause_named" | "resume_named" | "trigger_named" | "get_named" (req: NamedTimerRequest) => {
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
              old.into_value_and_detach().ctrl.handle.dispose();
              true
            });
            encode_rpc_bounded(&CancelTimerResponse { cancelled }, max_bytes)
          }
          "pause_named" => encode_rpc_bounded(&PauseNamedTimerResponse { paused: !reserved && lock(&state).accessible_named(&req.name, caller).is_some_and(|e| e.ctrl.pause()) }, max_bytes),
          "resume_named" => encode_rpc_bounded(&ResumeNamedTimerResponse { resumed: !reserved && lock(&state).accessible_named(&req.name, caller).is_some_and(|e| e.ctrl.resume()) }, max_bytes),
          "trigger_named" => {
            let triggered = if reserved {
              false
            } else {
              let mut g = lock(&state);
              let id = g.accessible_named(&req.name, caller).map(|e| e.timer_id);
              match id.and_then(|id| g.handles.get_mut(id)) {
                Some(entry) => entry.trigger_checked(caller)?,
                None => false,
              }
            };
            encode_rpc_bounded(&TriggerTimerResponse { triggered }, max_bytes)
          }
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
