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
use std::time::Duration;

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

pub fn timer_rpc_service(root_ctx: Context) -> WasmRpcService {
  let svc = TimerService::for_context(&root_ctx);
  type TimerMap = Arc<Mutex<HashMap<u64, (Option<u64>, TimerHandle)>>>;
  let handles: TimerMap = Arc::new(Mutex::new(HashMap::new()));
  let named_ids: Arc<Mutex<HashMap<String, u64>>> = Arc::new(Mutex::new(HashMap::new()));
  let next_id = Arc::new(AtomicU64::new(1));

  WasmRpcService::new_sync_with_context(SERVICE_TIMER, move |caller, method, payload| {
    let active_for_owner = |g: &HashMap<u64, (Option<u64>, TimerHandle)>| g.values().filter(|(o, _)| *o == caller.owner_id()).count();
    match method {
      "schedule" => {
        let req: ScheduleTimerRequest = decode_rpc(&payload)?;
        caller.check_event_capability(&req.event_name)?;
        if req.delay_ms < caller.min_timer_interval_ms() {
          return Err(format!("timer delay {}ms is below minimum allowed {}ms", req.delay_ms, caller.min_timer_interval_ms()));
        }
        let mut g = lock(&handles);
        if active_for_owner(&g) >= caller.max_active_timers() {
          return Err(format!("active timer limit exceeded (max {})", caller.max_active_timers()));
        }
        let id = next_id.fetch_add(1, Ordering::Relaxed);
        let root = root_ctx.root();
        let ev = req.event_name;
        let data = req.payload;
        let delay = Duration::from_millis(req.delay_ms);
        let h = if req.repeat {
          svc.interval_cb(delay, move || {
            let _ = root.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: ev.clone(), payload: data.clone(), hops: 1 });
          })
        } else {
          let hs = Arc::clone(&handles);
          svc.timeout_cb(delay, move || {
            lock(&hs).remove(&id);
            let _ = root.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: ev, payload: data, hops: 1 });
          })
        };
        g.insert(id, (caller.owner_id(), h));
        encode_rpc(&ScheduleTimerResponse { timer_id: id })
      }
      "cancel" => {
        let req: CancelTimerRequest = decode_rpc(&payload)?;
        let mut g = lock(&handles);
        let cancelled = if g.get(&req.timer_id).is_some_and(|(o, _)| caller.is_host() || *o == caller.owner_id()) {
          if let Some((_, h)) = g.remove(&req.timer_id) {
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
        let mut g = lock(&handles);
        if active_for_owner(&g) >= caller.max_active_timers() {
          return Err(format!("active timer limit exceeded (max {})", caller.max_active_timers()));
        }
        let sched = CronSchedule::parse_with_offset(&req.expression, req.utc_offset_secs).map_err(|e| e.to_string())?;
        let id = next_id.fetch_add(1, Ordering::Relaxed);
        let root = root_ctx.root();
        let ev = req.event_name;
        let data = req.payload;
        let h = svc
          .named_cron_cb(format!("__anon_cron_{id}"), sched, ConflictPolicy::Replace, move || {
            let _ = root.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: ev.clone(), payload: data.clone(), hops: 1 });
          })
          .map_err(|e| e.to_string())?;
        g.insert(id, (caller.owner_id(), h));
        encode_rpc(&ScheduleTimerResponse { timer_id: id })
      }
      "schedule_named" => {
        let req: ScheduleNamedTimerRequest = decode_rpc(&payload)?;
        caller.check_event_capability(&req.event_name)?;
        let root = root_ctx.root();
        let ev = req.event_name;
        let data = req.payload;
        let policy = map_policy(req.policy);
        let name = req.name.clone();
        let res = match req.kind {
          NamedTimerKind::Timeout { delay_ms } => {
            if delay_ms < caller.min_timer_interval_ms() {
              return Err(format!("timer delay {delay_ms}ms is below minimum allowed {}ms", caller.min_timer_interval_ms()));
            }
            svc.named_timeout_cb(name.clone(), Duration::from_millis(delay_ms), policy, move || {
              let _ = root.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: ev, payload: data, hops: 1 });
            })
          }
          NamedTimerKind::Interval { delay_ms } => {
            if delay_ms < caller.min_timer_interval_ms() {
              return Err(format!("timer delay {delay_ms}ms is below minimum allowed {}ms", caller.min_timer_interval_ms()));
            }
            svc.named_interval_cb(name.clone(), Duration::from_millis(delay_ms), policy, move || {
              let _ = root.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: ev.clone(), payload: data.clone(), hops: 1 });
            })
          }
          NamedTimerKind::Cron { expression, utc_offset_secs } => {
            let sched = CronSchedule::parse_with_offset(&expression, utc_offset_secs).map_err(|e| e.to_string())?;
            svc.named_cron_cb(name.clone(), sched, policy, move || {
              let _ = root.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: ev.clone(), payload: data.clone(), hops: 1 });
            })
          }
        };
        let handle = res.map_err(|e| e.to_string())?;
        let id = next_id.fetch_add(1, Ordering::Relaxed);
        lock(&handles).insert(id, (caller.owner_id(), handle));
        lock(&named_ids).insert(name, id);
        encode_rpc(&ScheduleTimerResponse { timer_id: id })
      }
      "cancel_named" => {
        let req: NamedTimerRequest = decode_rpc(&payload)?;
        lock(&named_ids).remove(&req.name);
        encode_rpc(&CancelTimerResponse { cancelled: svc.delete_named_timer(&req.name) })
      }
      "pause_named" => {
        let req: NamedTimerRequest = decode_rpc(&payload)?;
        encode_rpc(&PauseNamedTimerResponse { paused: svc.pause_named_timer(&req.name) })
      }
      "resume_named" => {
        let req: NamedTimerRequest = decode_rpc(&payload)?;
        encode_rpc(&ResumeNamedTimerResponse { resumed: svc.resume_named_timer(&req.name) })
      }
      "get_named" => {
        let req: NamedTimerRequest = decode_rpc(&payload)?;
        let id = lock(&named_ids).get(&req.name).copied().unwrap_or(0);
        let info = svc.get_named_timer(&req.name).map(|i| map_info(i, id));
        encode_rpc(&GetNamedTimerResponse { info })
      }
      "list_named" => {
        let ids = lock(&named_ids);
        let timers = svc
          .list_named_timers()
          .into_iter()
          .map(|i| {
            let id = ids.get(&i.name).copied().unwrap_or(0);
            map_info(i, id)
          })
          .collect();
        encode_rpc(&ListNamedTimersResponse { timers })
      }
      other => Err(format!("unknown timer method \"{other}\"")),
    }
  })
}
