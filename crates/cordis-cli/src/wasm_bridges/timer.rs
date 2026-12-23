//! Timer `postcard` RPC adapter backed by `cordis-timer`.

use crate::wasm_bridges::{decode_rpc, encode_rpc};
use cordis_core::Context;
use cordis_core::lock::lock;
use cordis_package_wasm::{
  CancelTimerRequest, CancelTimerResponse, ConflictPolicy as SdkConflictPolicy, GetNamedTimerResponse, ListNamedTimersResponse, NamedTimerInfo, NamedTimerKind, NamedTimerRequest,
  PauseNamedTimerResponse, ResumeNamedTimerResponse, SERVICE_TIMER, ScheduleCronRequest, ScheduleNamedTimerRequest, ScheduleTimerRequest, ScheduleTimerResponse, WasmEvent, WasmEventEnvelope,
  WasmRpcService,
};
use cordis_timer::{ConflictPolicy, CronSchedule, NamedTimerInfo as CoreNamedInfo, NamedTimerKind as CoreNamedKind, TimerHandle, TimerService};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const ANON_CRON_PREFIX: &str = "__anon_cron_";
const MAX_TIMER_DELAY_MS: u64 = 100 * 365 * 24 * 60 * 60 * 1_000;

fn validate_delay_ms(delay_ms: u64, min_ms: u64) -> Result<Duration, String> {
  if delay_ms < min_ms {
    return Err(format!("timer delay {delay_ms}ms is below minimum allowed {min_ms}ms"));
  }
  let delay = Duration::from_millis(delay_ms);
  if delay_ms > MAX_TIMER_DELAY_MS || Instant::now().checked_add(delay).is_none() {
    return Err(format!("timer delay {delay_ms}ms exceeds maximum allowed {MAX_TIMER_DELAY_MS}ms"));
  }
  Ok(delay)
}

#[derive(Default)]
struct TimerBridgeState {
  handles: HashMap<u64, (Option<u64>, Option<String>, TimerHandle)>,
  named_ids: HashMap<String, (Option<u64>, u64)>,
  active_counts: HashMap<Option<u64>, usize>,
}

impl TimerBridgeState {
  fn active_count(&self, owner: Option<u64>) -> usize {
    self.active_counts.get(&owner).copied().unwrap_or(0)
  }

  fn inc_active(&mut self, owner: Option<u64>) {
    *self.active_counts.entry(owner).or_insert(0) += 1;
  }

  fn dec_active(&mut self, owner: Option<u64>) {
    if let Some(c) = self.active_counts.get_mut(&owner) {
      if *c <= 1 {
        self.active_counts.remove(&owner);
      } else {
        *c -= 1;
      }
    }
  }

  fn insert_handle(&mut self, id: u64, owner: Option<u64>, name: Option<String>, handle: TimerHandle) {
    self.handles.insert(id, (owner, name, handle));
    self.inc_active(owner);
  }

  fn remove_handle(&mut self, id: u64) -> Option<(Option<u64>, Option<String>, TimerHandle)> {
    let entry = self.handles.remove(&id)?;
    self.dec_active(entry.0);
    if let Some(ref name) = entry.1
      && self.named_ids.get(name).is_some_and(|(_, nid)| *nid == id)
    {
      self.named_ids.remove(name);
    }
    Some(entry)
  }
}

fn map_policy(p: SdkConflictPolicy) -> ConflictPolicy {
  match p {
    SdkConflictPolicy::Reject => ConflictPolicy::Reject,
    SdkConflictPolicy::Replace => ConflictPolicy::Replace,
  }
}

fn map_info(i: CoreNamedInfo, timer_id: u64) -> NamedTimerInfo {
  let kind = match i.kind {
    CoreNamedKind::Timeout { delay_ms } => NamedTimerKind::Timeout { delay_ms },
    CoreNamedKind::Interval { delay_ms } => NamedTimerKind::Interval { delay_ms },
    CoreNamedKind::Cron { expression, utc_offset_secs } => NamedTimerKind::Cron { expression, utc_offset_secs },
  };
  NamedTimerInfo {
    name: i.name,
    timer_id,
    kind,
    next_run_utc_ms: i.next_run_utc_ms,
    paused: i.paused,
    last_run_utc_ms: i.last_run_utc_ms,
    run_count: i.run_count,
    skipped_count: i.skipped_count,
    running: i.running,
  }
}

fn register_timer_cleanup(ctx: Option<&Context>, state: &Arc<Mutex<TimerBridgeState>>, id: u64) {
  if let Some(ctx) = ctx {
    let st = Arc::clone(state);
    let _ = ctx.effect(
      move || {
        Ok(cordis_core::EffectOutput::sync(move || {
          if let Some((_, _, h)) = lock(&st).remove_handle(id) {
            h.dispose();
          }
          Ok(())
        }))
      },
      Some("timer:handle"),
    );
  }
}

pub fn timer_rpc_service(root_ctx: Context) -> WasmRpcService {
  let svc = TimerService::for_context(&root_ctx);
  let state: Arc<Mutex<TimerBridgeState>> = Arc::new(Mutex::new(TimerBridgeState::default()));
  let next_id = Arc::new(AtomicU64::new(1));

  WasmRpcService::new_sync_with_context(SERVICE_TIMER, move |caller, method, payload| match method {
    "schedule" => {
      let req: ScheduleTimerRequest = decode_rpc(&payload)?;
      caller.check_event_capability(&req.event_name)?;
      let delay = validate_delay_ms(req.delay_ms, caller.min_timer_interval_ms())?;
      let mut g = lock(&state);
      if g.active_count(caller.owner_id()) >= caller.max_active_timers() {
        return Err(format!("active timer limit exceeded (max {})", caller.max_active_timers()));
      }
      let id = next_id.fetch_add(1, Ordering::Relaxed);
      let root = root_ctx.root();
      let ev = req.event_name;
      let data = req.payload;
      let h = if req.repeat {
        svc.interval_cb(delay, move || {
          let _ = root.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: ev.clone(), payload: data.clone(), hops: 1 });
        })
      } else {
        let st = Arc::clone(&state);
        svc.timeout_cb(delay, move || {
          lock(&st).remove_handle(id);
          let _ = root.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: ev, payload: data, hops: 1 });
        })
      };
      g.insert_handle(id, caller.owner_id(), None, h);
      drop(g);
      register_timer_cleanup(caller.ctx(), &state, id);
      encode_rpc(&ScheduleTimerResponse { timer_id: id })
    }
    "cancel" => {
      let req: CancelTimerRequest = decode_rpc(&payload)?;
      let mut g = lock(&state);
      let cancelled = if g.handles.get(&req.timer_id).is_some_and(|(o, _, _)| caller.is_host() || *o == caller.owner_id()) {
        if let Some((_, _, h)) = g.remove_handle(req.timer_id) {
          h.dispose();
          true
        } else {
          false
        }
      } else {
        false
      };
      encode_rpc(&CancelTimerResponse { cancelled })
    }
    "schedule_cron" => {
      let req: ScheduleCronRequest = decode_rpc(&payload)?;
      caller.check_event_capability(&req.event_name)?;
      let sched = CronSchedule::parse_with_offset(&req.expression, req.utc_offset_secs).map_err(|e| e.to_string())?;
      let mut g = lock(&state);
      if g.active_count(caller.owner_id()) >= caller.max_active_timers() {
        return Err(format!("active timer limit exceeded (max {})", caller.max_active_timers()));
      }
      let id = next_id.fetch_add(1, Ordering::Relaxed);
      let root = root_ctx.root();
      let ev = req.event_name;
      let data = req.payload;
      let h = svc
        .named_cron_cb(format!("{ANON_CRON_PREFIX}{id}"), sched, ConflictPolicy::Replace, move || {
          let _ = root.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: ev.clone(), payload: data.clone(), hops: 1 });
        })
        .map_err(|e| e.to_string())?;
      g.insert_handle(id, caller.owner_id(), None, h);
      drop(g);
      register_timer_cleanup(caller.ctx(), &state, id);
      encode_rpc(&ScheduleTimerResponse { timer_id: id })
    }
    "schedule_named" => {
      let req: ScheduleNamedTimerRequest = decode_rpc(&payload)?;
      caller.check_event_capability(&req.event_name)?;
      if !caller.is_host() && req.name.starts_with(ANON_CRON_PREFIX) {
        return Err(format!("access denied: timer name {:?} is reserved", req.name));
      }
      let policy = map_policy(req.policy);
      let validated_kind = match req.kind {
        NamedTimerKind::Timeout { delay_ms } => (Some(validate_delay_ms(delay_ms, caller.min_timer_interval_ms())?), None, false),
        NamedTimerKind::Interval { delay_ms } => (Some(validate_delay_ms(delay_ms, caller.min_timer_interval_ms())?), None, true),
        NamedTimerKind::Cron { expression, utc_offset_secs } => (None, Some(CronSchedule::parse_with_offset(&expression, utc_offset_secs).map_err(|e| e.to_string())?), false),
      };
      let mut g = lock(&state);
      let existing = g.named_ids.get(&req.name).copied();
      if let Some((existing_owner, _)) = existing {
        if !caller.is_host() && existing_owner != caller.owner_id() {
          return Err(format!("access denied: named timer {:?} is owned by another caller", req.name));
        }
      } else if !caller.is_host() && svc.get_named_timer(&req.name).is_some() {
        return Err(format!("access denied: named timer {:?} is owned by another caller", req.name));
      }
      let replacing_own = existing.is_some_and(|(o, _)| o == caller.owner_id());
      if !replacing_own && g.active_count(caller.owner_id()) >= caller.max_active_timers() {
        return Err(format!("active timer limit exceeded (max {})", caller.max_active_timers()));
      }
      let id = next_id.fetch_add(1, Ordering::Relaxed);
      let root = root_ctx.root();
      let ev = req.event_name;
      let data = req.payload;
      let name = req.name;
      let res = match validated_kind {
        (Some(delay), None, false) => {
          let st = Arc::clone(&state);
          svc.named_timeout_cb(name.clone(), delay, policy, move || {
            lock(&st).remove_handle(id);
            let _ = root.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: ev, payload: data, hops: 1 });
          })
        }
        (Some(delay), None, true) => svc.named_interval_cb(name.clone(), delay, policy, move || {
          let _ = root.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: ev.clone(), payload: data.clone(), hops: 1 });
        }),
        (None, Some(sched), _) => svc.named_cron_cb(name.clone(), sched, policy, move || {
          let _ = root.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: ev.clone(), payload: data.clone(), hops: 1 });
        }),
        _ => unreachable!(),
      };
      let handle = res.map_err(|e| e.to_string())?;
      if let Some((_, old_id)) = existing {
        g.remove_handle(old_id);
      }
      g.insert_handle(id, caller.owner_id(), Some(name.clone()), handle);
      g.named_ids.insert(name, (caller.owner_id(), id));
      drop(g);
      register_timer_cleanup(caller.ctx(), &state, id);
      encode_rpc(&ScheduleTimerResponse { timer_id: id })
    }
    "cancel_named" => {
      let req: NamedTimerRequest = decode_rpc(&payload)?;
      if !caller.is_host() && req.name.starts_with(ANON_CRON_PREFIX) {
        return encode_rpc(&CancelTimerResponse { cancelled: false });
      }
      let mut g = lock(&state);
      let cancelled = match g.named_ids.get(&req.name).copied() {
        Some((owner, id)) if caller.is_host() || owner == caller.owner_id() => {
          g.remove_handle(id);
          svc.delete_named_timer(&req.name)
        }
        None if caller.is_host() => svc.delete_named_timer(&req.name),
        _ => false,
      };
      encode_rpc(&CancelTimerResponse { cancelled })
    }
    "pause_named" => {
      let req: NamedTimerRequest = decode_rpc(&payload)?;
      if !caller.is_host() && req.name.starts_with(ANON_CRON_PREFIX) {
        return encode_rpc(&PauseNamedTimerResponse { paused: false });
      }
      let g = lock(&state);
      let allowed = caller.is_host() || g.named_ids.get(&req.name).is_some_and(|(o, _)| *o == caller.owner_id());
      encode_rpc(&PauseNamedTimerResponse { paused: allowed && svc.pause_named_timer(&req.name) })
    }
    "resume_named" => {
      let req: NamedTimerRequest = decode_rpc(&payload)?;
      if !caller.is_host() && req.name.starts_with(ANON_CRON_PREFIX) {
        return encode_rpc(&ResumeNamedTimerResponse { resumed: false });
      }
      let g = lock(&state);
      let allowed = caller.is_host() || g.named_ids.get(&req.name).is_some_and(|(o, _)| *o == caller.owner_id());
      encode_rpc(&ResumeNamedTimerResponse { resumed: allowed && svc.resume_named_timer(&req.name) })
    }
    "get_named" => {
      let req: NamedTimerRequest = decode_rpc(&payload)?;
      if !caller.is_host() && req.name.starts_with(ANON_CRON_PREFIX) {
        return encode_rpc(&GetNamedTimerResponse { info: None });
      }
      let g = lock(&state);
      let entry = g.named_ids.get(&req.name).copied();
      let allowed = caller.is_host() || entry.is_some_and(|(o, _)| o == caller.owner_id());
      let info = if allowed {
        let id = entry.map_or(0, |(_, id)| id);
        svc.get_named_timer(&req.name).map(|i| map_info(i, id))
      } else {
        None
      };
      encode_rpc(&GetNamedTimerResponse { info })
    }
    "list_named" => {
      let g = lock(&state);
      let timers = svc
        .list_named_timers()
        .into_iter()
        .filter(|i| !i.name.starts_with(ANON_CRON_PREFIX))
        .filter_map(|i| {
          let entry = g.named_ids.get(&i.name).copied();
          if !caller.is_host() && !entry.is_some_and(|(o, _)| o == caller.owner_id()) {
            return None;
          }
          let id = entry.map_or(0, |(_, id)| id);
          Some(map_info(i, id))
        })
        .collect();
      encode_rpc(&ListNamedTimersResponse { timers })
    }
    other => Err(format!("unknown timer method \"{other}\"")),
  })
}
