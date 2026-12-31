use super::encode_rpc_bounded;
use crate::wire::services::SERVICE_TIMER;
use crate::wire::services::timer::{
  ActiveTimerCountResponse, CancelTimerRequest, CancelTimerResponse, ConflictPolicy, GetNamedTimerResponse, GetTimerResponse, ListNamedTimersResponse, ListTimersResponse, NamedTimerInfo,
  NamedTimerKind, NamedTimerRequest, NextRunsRequest, NextRunsResponse, PauseNamedTimerResponse, PauseTimerResponse, ResumeNamedTimerResponse, ResumeTimerResponse, ScheduleCronRequest,
  ScheduleNamedTimerRequest, ScheduleTimerRequest, ScheduleTimerResponse, TimerIdRequest, TimerInfo, TriggerTimerResponse, WireTimerKind,
};
use crate::{WasmEvent, WasmEventEnvelope, WasmRpcCallerContext, WasmRpcService};
use cordis_core::{
  Context,
  lock::{read, write},
};
use cordis_integrity::fxhash::FxHashMap;
use cordis_timer::{CronSchedule, TimerHandle, TimerKind, TimerService};
use std::{
  collections::{BTreeMap, BTreeSet, HashMap},
  sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
  sync::{Arc, RwLock},
  time::{Duration, Instant},
};
const ANON_CRON_PREFIX: &str = "__anon_cron_";
const MAX_NEXT_RUNS_COUNT: usize = 256;
const CRON_MIN_INTERVAL_SAMPLES: usize = 64;
fn is_reserved_name_for_caller(caller: &WasmRpcCallerContext, name: &str) -> bool {
  !caller.is_host() && name.starts_with(ANON_CRON_PREFIX)
}
fn is_owned_by_caller(caller: &WasmRpcCallerContext, owner: Option<u64>) -> bool {
  caller.is_host() || owner == caller.owner_id()
}
fn try_commit_timeout_phase(timeout_phase: Option<&Arc<AtomicU8>>) -> bool {
  timeout_phase.is_none_or(|p| p.compare_exchange(PHASE_REGISTERING, PHASE_REGISTERED, Ordering::AcqRel, Ordering::Acquire).is_ok())
}
const fn map_timer_kind(kind: TimerKind) -> WireTimerKind {
  match kind {
    TimerKind::After | TimerKind::At => WireTimerKind::After,
    TimerKind::Every | TimerKind::FixedDelay | TimerKind::Custom => WireTimerKind::Every,
    TimerKind::Cron => WireTimerKind::Cron,
    TimerKind::Custom => WireTimerKind::Custom,
  }
}
fn check_timer_quota(state: &TimerBridgeState, caller: &WasmRpcCallerContext) -> Result<(), String> {
  if state.handles.count(caller.owner_id()) >= caller.max_active_timers() {
    return Err(format!("active timer limit exceeded (max {})", caller.max_active_timers()));
  }
  Ok(())
}
fn effective_hops(base: u8, trigger_hops: &AtomicU8) -> u8 {
  let override_hops = trigger_hops.swap(0, Ordering::AcqRel);
  if override_hops > 0 { override_hops } else { base }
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
fn register_timer_cleanup(ctx: Option<&Context>, state: &Arc<RwLock<TimerBridgeState>>, id: u64) -> Result<(), String> {
  super::register_bridge_cleanup(super::BridgeCleanupTarget { ctx, state, id, label: "timer:handle", kind: "timer" }, |g| &mut g.handles, TimerBridgeState::remove_handle, |e| e.ctrl.handle.dispose())
}
fn emit_wasm_event(root: &Context, ev: &str, data: &Arc<[u8]>, hops: u8) {
  let _ = root.emit::<WasmEvent>(&WasmEventEnvelope { event_name: ev.to_owned(), payload: Arc::clone(data), hops });
}
fn validate_timer_name(name: &str) -> Result<(), String> {
  if name.is_empty() {
    return Err("timer name must not be empty".to_owned());
  }
  if name.len() > MAX_NAMED_TIMER_NAME_BYTES {
    return Err(format!("timer name ({} bytes) exceeds maximum allowed ({MAX_NAMED_TIMER_NAME_BYTES} bytes)", name.len()));
  }
  Ok(())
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
#[derive(Clone)]
struct TimerControl {
  handle: TimerHandle,
  oneshot_gate: Option<Arc<OneshotPauseGate>>,
  base_hops: u8,
  trigger_hops: Arc<AtomicU8>,
}
struct NamedEntry {
  timer_id: u64,
  owner: Option<u64>,
  kind: NamedTimerKind,
  ctrl: TimerControl,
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
#[derive(Default)]
struct TimerBridgeState {
  handles: super::OwnedBridgeTable<TimerEntry>,
  handles_by_owner: FxHashMap<Option<u64>, BTreeSet<u64>>,
  named: BTreeMap<String, NamedEntry>,
  named_by_owner: FxHashMap<Option<u64>, BTreeSet<String>>,
  anon_dedup: HashMap<AnonTimerDedupKey, u64>,
}
struct TimeoutCleanupGuard {
  state: Arc<RwLock<TimerBridgeState>>,
  id: u64,
  phase: Arc<AtomicU8>,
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
struct AnonTimerSpec {
  kind: WireTimerKind,
  event_name: String,
  hops: u8,
  dedup_key: AnonTimerDedupKey,
}
#[derive(Clone, PartialEq, Eq, Hash)]
enum TimerScheduleParams {
  DelayMs(u64),
  Cron { expression: String, utc_offset_secs: i32 },
}
fn schedule_oneshot_timeout(
  svc: TimerService, owner_ctx: &Context, delay: Duration, state: &Arc<RwLock<TimerBridgeState>>, id: u64, event: TimerEvent, gate: Option<Arc<OneshotPauseGate>>,
) -> (TimerHandle, Option<Arc<AtomicU8>>) {
  let phase = Arc::new(AtomicU8::new(PHASE_REGISTERING));
  let cleanup = TimeoutCleanupGuard { state: Arc::clone(state), id, phase: Arc::clone(&phase) };
  let h = svc.after_in(owner_ctx, delay, async move {
    drop(cleanup);
    if gate.as_ref().is_none_or(|g| g.force_emit.swap(false, Ordering::AcqRel) || !g.paused.load(Ordering::Acquire)) {
      emit_wasm_event(&event.root, &event.ev, &event.data, effective_hops(event.hops, &event.trigger_hops));
    }
  });
  (h, Some(phase))
}
fn parse_and_validate_cron(expr: &str, offset: i32, min_ms: u64) -> Result<CronSchedule, String> {
  let sched = CronSchedule::parse_with_offset(expr, offset).map_err(|e| e.to_string())?;
  if min_ms <= 1_000 {
    return Ok(sched);
  }
  let Some(mut prev) = sched.next_utc_secs_after(0) else {
    return Ok(sched);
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
  Ok(sched)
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
      let ok = self.handle.trigger();
      if !ok {
        g.force_emit.store(false, Ordering::Release);
      }
      ok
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
    emit_wasm_event(&root, &ev, &data, effective_hops(hops, &trigger_hops));
    std::future::ready(())
  }
}
impl NamedEntry {
  fn to_info(&self, name: &str) -> NamedTimerInfo {
    let paused = self.ctrl.is_paused();
    NamedTimerInfo {
      name: name.to_owned(),
      timer_id: self.timer_id,
      kind: self.kind.clone(),
      next_run_utc_ms: (!paused).then(|| self.ctrl.handle.next_run()).flatten(),
      paused,
      last_run_utc_ms: self.ctrl.handle.previous_run(),
      run_count: self.ctrl.handle.runs(),
      skipped_count: 0,
      running: self.ctrl.handle.is_running(),
    }
  }
}
impl TimerEntry {
  fn next_runs(&self, count: usize) -> Vec<i64> {
    if self.ctrl.is_paused() { Vec::new() } else { self.ctrl.handle.next_runs(count) }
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
      next_run_utc_ms: (!paused).then(|| self.ctrl.handle.next_run()).flatten(),
      previous_run_utc_ms: self.ctrl.handle.previous_run(),
      runs: self.ctrl.handle.runs(),
    }
  }
  fn trigger_checked(&mut self, caller: &WasmRpcCallerContext) -> Result<bool, String> {
    let (trigger_hops, min_ms, now) = (caller.next_event_hops(&self.event_name)?, caller.min_timer_interval_ms(), tokio::time::Instant::now());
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
}
impl TimerBridgeState {
  fn accessible_named(&self, name: &str, caller: &WasmRpcCallerContext) -> Option<&NamedEntry> {
    self.named.get(name).filter(|e| is_owned_by_caller(caller, e.owner))
  }
  fn accessible_handle(&self, id: u64, caller: &WasmRpcCallerContext) -> Option<&TimerEntry> {
    self.handles.get_entry(id).filter(|e| is_owned_by_caller(caller, e.owner)).map(|e| &e.value)
  }
  fn accessible_handle_mut(&mut self, id: u64, caller: &WasmRpcCallerContext) -> Option<&mut TimerEntry> {
    self.handles.get_entry(id).is_some_and(|e| is_owned_by_caller(caller, e.owner)).then(|| self.handles.get_mut(id)).flatten()
  }
  fn list_handles_for(&self, caller: &WasmRpcCallerContext) -> Vec<TimerInfo> {
    if caller.is_host() {
      let mut timers: Vec<TimerInfo> = self.handles.iter().map(|(id, e)| e.value.to_info(id)).collect();
      timers.sort_by_key(|t| t.timer_id);
      timers
    } else {
      self.handles_by_owner.get(&caller.owner_id()).map_or_else(Vec::new, |ids| ids.iter().filter_map(|&id| self.handles.get(id).map(|e| e.to_info(id))).collect())
    }
  }
  fn active_count_for(&self, caller: &WasmRpcCallerContext) -> u64 {
    if caller.is_host() {
      self.handles.iter().filter(|(_, e)| e.value.ctrl.handle.is_active()).count() as u64
    } else {
      self.handles_by_owner.get(&caller.owner_id()).map_or(0, |ids| ids.iter().filter(|&&id| self.handles.get(id).is_some_and(|e| e.ctrl.handle.is_active())).count() as u64)
    }
  }
  fn list_named_for(&self, caller: &WasmRpcCallerContext) -> Vec<NamedTimerInfo> {
    if caller.is_host() {
      self.named.iter().map(|(name, e)| e.to_info(name)).collect()
    } else {
      self.named_by_owner.get(&caller.owner_id()).map_or_else(Vec::new, |names| names.iter().filter_map(|name| self.named.get(name).map(|e| e.to_info(name))).collect())
    }
  }
  fn insert_handle(&mut self, id: u64, owner: Option<u64>, entry: TimerEntry) {
    if let Some(ref key) = entry.dedup_key {
      self.anon_dedup.entry(key.clone()).or_insert(id);
    }
    self.handles.insert(id, owner, entry);
    self.handles_by_owner.entry(owner).or_default().insert(id);
  }
  fn insert_named(&mut self, name: String, entry: NamedEntry) {
    self.named_by_owner.entry(entry.owner).or_default().insert(name.clone());
    self.named.insert(name, entry);
  }
  fn remove_handle(&mut self, id: u64) -> Option<super::OwnedBridgeEntry<TimerEntry>> {
    let entry = self.handles.remove(id)?;
    if let Some(ids) = self.handles_by_owner.get_mut(&entry.owner) {
      ids.remove(&id);
      if ids.is_empty() {
        self.handles_by_owner.remove(&entry.owner);
      }
    }
    if let Some(ref key) = entry.value.dedup_key
      && self.anon_dedup.get(key) == Some(&id)
    {
      self.anon_dedup.remove(key);
    }
    if let Some(ref name) = entry.value.name
      && self.named.get(name).is_some_and(|n| n.timer_id == id)
      && let Some(removed_named) = self.named.remove(name)
      && let Some(names) = self.named_by_owner.get_mut(&removed_named.owner)
    {
      names.remove(name);
      if names.is_empty() {
        self.named_by_owner.remove(&removed_named.owner);
      }
    }
    Some(entry)
  }
}
const PHASE_REGISTERING: u8 = 0;
const PHASE_REGISTERED: u8 = 1;
const PHASE_DROPPED_EARLY: u8 = 2;
const PHASE_SUPPRESSED: u8 = 3;
pub const MAX_NAMED_TIMER_NAME_BYTES: usize = 256;
impl Drop for TimeoutCleanupGuard {
  fn drop(&mut self) {
    if self.phase.compare_exchange(PHASE_REGISTERING, PHASE_DROPPED_EARLY, Ordering::AcqRel, Ordering::Acquire).is_err() && self.phase.load(Ordering::Acquire) == PHASE_REGISTERED {
      let removed = write(&self.state).remove_handle(self.id);
      if let Some(entry) = removed {
        drop(entry.into_value_and_detach());
      }
    }
  }
}
fn commit_timer_handle(
  mut g: std::sync::RwLockWriteGuard<'_, TimerBridgeState>, state: &Arc<RwLock<TimerBridgeState>>, caller: &WasmRpcCallerContext, commit: PendingTimerCommit,
) -> Result<Vec<u8>, String> {
  let PendingTimerCommit { id, event_name, kind, dedup_key, named, ctrl, timeout_phase, old_removed, encoded } = commit;
  let inserted = try_commit_timeout_phase(timeout_phase.as_ref());
  if inserted {
    let name = named.as_ref().map(|(n, _)| n.clone());
    g.insert_handle(id, caller.owner_id(), TimerEntry { name, dedup_key, event_name, kind, ctrl, timeout_phase, last_triggered: None });
    if let Some((n, entry)) = named {
      g.insert_named(n, entry);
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
fn schedule_anon_timer(
  state: &Arc<RwLock<TimerBridgeState>>, next_id: &AtomicU64, root_ctx: &Context, caller: &WasmRpcCallerContext, max_bytes: usize, spec: AnonTimerSpec,
  build: impl FnOnce(u64, Context, &Context, Arc<AtomicU8>) -> (TimerHandle, Option<Arc<AtomicU8>>),
) -> Result<Vec<u8>, String> {
  let g = write(state);
  if caller.is_reapply()
    && let Some(&existing_id) = g.anon_dedup.get(&spec.dedup_key)
  {
    drop(g);
    return encode_rpc_bounded(&ScheduleTimerResponse { timer_id: existing_id }, max_bytes);
  }
  check_timer_quota(&g, caller)?;
  let (id, root, owner_ctx) = (next_id.fetch_add(1, Ordering::Relaxed), root_ctx.clone(), caller.ctx().unwrap_or(root_ctx));
  let (encoded, trigger_hops) = (encode_rpc_bounded(&ScheduleTimerResponse { timer_id: id }, max_bytes)?, Arc::new(AtomicU8::new(0)));
  let (handle, timeout_phase) = build(id, root, owner_ctx, Arc::clone(&trigger_hops));
  commit_timer_handle(
    g,
    state,
    caller,
    PendingTimerCommit {
      id,
      event_name: spec.event_name,
      kind: spec.kind,
      dedup_key: Some(spec.dedup_key),
      named: None,
      ctrl: TimerControl { handle, oneshot_gate: None, base_hops: spec.hops, trigger_hops },
      timeout_phase,
      old_removed: None,
      encoded,
    },
  )
}
pub fn timer_rpc_service(root_ctx: Context) -> WasmRpcService {
  let svc = TimerService;
  let state: Arc<RwLock<TimerBridgeState>> = Arc::new(RwLock::new(TimerBridgeState::default()));
  let next_id = Arc::new(AtomicU64::new(1));
  WasmRpcService::new_sync_borrowed_with_context(SERVICE_TIMER, move |caller, method, payload| {
    let max_bytes = caller.max_payload_bytes();
    rpc_dispatch! {
      "timer", method, payload, max_bytes;
      "schedule" (req: ScheduleTimerRequest) => {
        caller.check_event_capability(&req.event_name)?;
        let (hops, delay) = (caller.next_event_hops(&req.event_name)?, validate_delay_ms(req.delay_ms, caller.min_timer_interval_ms())?);
        let (kind, data) = (if req.repeat { WireTimerKind::Every } else { WireTimerKind::After }, Arc::<[u8]>::from(req.payload));
        let dedup_key = AnonTimerDedupKey { owner_id: caller.owner_id(), kind, schedule: TimerScheduleParams::DelayMs(req.delay_ms), event_name: req.event_name.clone(), payload: Arc::clone(&data) };
        let spec = AnonTimerSpec { kind, event_name: req.event_name.clone(), hops, dedup_key };
        schedule_anon_timer(&state, &next_id, &root_ctx, caller, max_bytes, spec, |id, root, owner_ctx, trigger_hops| {
          if req.repeat {
            (svc.every_in(owner_ctx, delay, make_event_emitter(root, req.event_name, data, hops, trigger_hops)), None)
          } else {
            schedule_oneshot_timeout(svc, owner_ctx, delay, &state, id, TimerEvent { root, ev: req.event_name, data, hops, trigger_hops }, None)
          }
        })
      },
      "cancel" (req: CancelTimerRequest) -> {
        let cancelled = super::remove_owned_entry(&state, req.timer_id, caller, |g| &g.handles, TimerBridgeState::remove_handle, |v| v.ctrl.handle.dispose());
        Ok::<_, String>(CancelTimerResponse { cancelled })
      },
      "pause" | "resume" | "trigger" | "get" (req: TimerIdRequest) => match method {
        "pause" => encode_rpc_bounded(&PauseTimerResponse { paused: read(&state).accessible_handle(req.timer_id, caller).is_some_and(|e| e.ctrl.pause()) }, max_bytes),
        "resume" => encode_rpc_bounded(&ResumeTimerResponse { resumed: read(&state).accessible_handle(req.timer_id, caller).is_some_and(|e| e.ctrl.resume()) }, max_bytes),
        "trigger" => {
          let triggered = match write(&state).accessible_handle_mut(req.timer_id, caller) {
            Some(entry) => entry.trigger_checked(caller)?,
            None => false,
          };
          encode_rpc_bounded(&TriggerTimerResponse { triggered }, max_bytes)
        }
        _ => encode_rpc_bounded(&GetTimerResponse { info: read(&state).accessible_handle(req.timer_id, caller).map(|e| e.to_info(req.timer_id)) }, max_bytes),
      },
      "list" (_req: ()) -> Ok::<_, String>(ListTimersResponse { timers: read(&state).list_handles_for(caller) }),
      "active_count" (_req: ()) -> Ok::<_, String>(ActiveTimerCountResponse { count: read(&state).active_count_for(caller) }),
      "next_runs" (req: NextRunsRequest) -> {
        let count = usize::try_from(req.count).unwrap_or(MAX_NEXT_RUNS_COUNT).min(MAX_NEXT_RUNS_COUNT);
        let timestamps_utc_ms = read(&state).accessible_handle(req.timer_id, caller).map_or_else(Vec::new, |e| e.next_runs(count));
        Ok::<_, String>(NextRunsResponse { timestamps_utc_ms })
      },
      "schedule_cron" (req: ScheduleCronRequest) => {
        caller.check_event_capability(&req.event_name)?;
        let (hops, sched) = (caller.next_event_hops(&req.event_name)?, parse_and_validate_cron(&req.expression, req.utc_offset_secs, caller.min_timer_interval_ms())?);
        let data = Arc::<[u8]>::from(req.payload);
        let dedup_key = AnonTimerDedupKey {
          owner_id: caller.owner_id(),
          kind: WireTimerKind::Cron,
          schedule: TimerScheduleParams::Cron { expression: req.expression, utc_offset_secs: req.utc_offset_secs },
          event_name: req.event_name.clone(),
          payload: Arc::clone(&data)
        };
        let spec = AnonTimerSpec { kind: WireTimerKind::Cron, event_name: req.event_name.clone(), hops, dedup_key };
        schedule_anon_timer(&state, &next_id, &root_ctx, caller, max_bytes, spec, |_id, root, owner_ctx, trigger_hops| {
          (svc.cron_in(owner_ctx, sched, make_event_emitter(root, req.event_name, data, hops, trigger_hops)), None)
        })
      },
      "schedule_named" (req: ScheduleNamedTimerRequest) => {
        enum ValidatedKind { Timeout(Duration), Interval(Duration), Cron(CronSchedule) }
        caller.check_event_capability(&req.event_name)?;
        let hops = caller.next_event_hops(&req.event_name)?;
        validate_timer_name(&req.name)?;
        if is_reserved_name_for_caller(caller, &req.name) { return Err(format!("access denied: timer name {:?} is reserved", req.name)); }
        let validated_kind = match &req.kind {
          NamedTimerKind::Timeout { delay_ms } => ValidatedKind::Timeout(validate_delay_ms(*delay_ms, caller.min_timer_interval_ms())?),
          NamedTimerKind::Interval { delay_ms } => ValidatedKind::Interval(validate_delay_ms(*delay_ms, caller.min_timer_interval_ms())?),
          NamedTimerKind::Cron { expression, utc_offset_secs } => ValidatedKind::Cron(parse_and_validate_cron(expression, *utc_offset_secs, caller.min_timer_interval_ms())?),
        };
        let mut g = write(&state);
        let existing = g.named.get(&req.name).map(|e| (e.owner, e.timer_id));
        if let Some((existing_owner, existing_id)) = existing {
          if !is_owned_by_caller(caller, existing_owner) { return Err(format!("access denied: named timer {:?} is owned by another caller", req.name)); }
          if caller.is_reapply() { drop(g); return encode_rpc_bounded(&ScheduleTimerResponse { timer_id: existing_id }, max_bytes); }
          if matches!(req.policy, ConflictPolicy::Reject) { return Err(format!("named timer '{}' already exists", req.name)); }
        }
        if existing.is_none_or(|(o, _)| o != caller.owner_id()) { check_timer_quota(&g, caller)?; }
        let id = next_id.fetch_add(1, Ordering::Relaxed);
        let encoded = encode_rpc_bounded(&ScheduleTimerResponse { timer_id: id }, max_bytes)?;
        if let Some((_, old_id)) = existing
          && let Some(p) = g.handles.get(old_id).and_then(|e| e.timeout_phase.clone())
        {
          p.store(PHASE_SUPPRESSED, Ordering::Release);
        }
        let (root, owner_ctx, ev, data, name) = (root_ctx.clone(), caller.ctx().unwrap_or(&root_ctx), req.event_name, Arc::<[u8]>::from(req.payload), req.name);
        let (trigger_hops, event_name) = (Arc::new(AtomicU8::new(0)), ev.clone());
        let (wire_kind, handle, timeout_phase, oneshot_gate) = match validated_kind {
          ValidatedKind::Timeout(delay) => {
            let gate = Arc::new(OneshotPauseGate::default());
            let (h, phase) =
              schedule_oneshot_timeout(svc, owner_ctx, delay, &state, id, TimerEvent { root, ev, data, hops, trigger_hops: Arc::clone(&trigger_hops) }, Some(Arc::clone(&gate)));
            (WireTimerKind::After, h, phase, Some(gate))
          }
          ValidatedKind::Interval(delay) => (WireTimerKind::Every, svc.every_in(owner_ctx, delay, make_event_emitter(root, ev, data, hops, Arc::clone(&trigger_hops))), None, None),
          ValidatedKind::Cron(sched) => (WireTimerKind::Cron, svc.cron_in(owner_ctx, sched, make_event_emitter(root, ev, data, hops, Arc::clone(&trigger_hops))), None, None),
        };
        let (old_removed, ctrl) = (existing.and_then(|(_, old_id)| g.remove_handle(old_id)), TimerControl { handle, oneshot_gate, base_hops: hops, trigger_hops });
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
                let mut g = write(&state);
                g.accessible_named(&req.name, caller).map(|e| e.timer_id).and_then(|id| g.remove_handle(id))
              })
              .flatten();
            let cancelled = removed.is_some_and(|old| {
              old.into_value_and_detach().ctrl.handle.dispose();
              true
            });
            encode_rpc_bounded(&CancelTimerResponse { cancelled }, max_bytes)
          }
          "pause_named" => encode_rpc_bounded(&PauseNamedTimerResponse { paused: !reserved && read(&state).accessible_named(&req.name, caller).is_some_and(|e| e.ctrl.pause()) }, max_bytes),
          "resume_named" => encode_rpc_bounded(&ResumeNamedTimerResponse { resumed: !reserved && read(&state).accessible_named(&req.name, caller).is_some_and(|e| e.ctrl.resume()) }, max_bytes),
          "trigger_named" => {
            let triggered = if reserved {
              false
            } else {
              let mut g = write(&state);
              let id = g.accessible_named(&req.name, caller).map(|e| e.timer_id);
              match id.and_then(|id| g.handles.get_mut(id)) {
                Some(entry) => entry.trigger_checked(caller)?,
                None => false,
              }
            };
            encode_rpc_bounded(&TriggerTimerResponse { triggered }, max_bytes)
          }
          _ => encode_rpc_bounded(&GetNamedTimerResponse { info: (!reserved).then(|| read(&state).accessible_named(&req.name, caller).map(|e| e.to_info(&req.name))).flatten() }, max_bytes),
        }
      },
      "list_named" (_req: ()) -> Ok::<_, String>(ListNamedTimersResponse { timers: read(&state).list_named_for(caller) })
    }
  })
}
