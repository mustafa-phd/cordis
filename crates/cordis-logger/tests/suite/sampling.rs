use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_logger::{Exporter, ExporterConfig, LogValue, LoggerLevel, LoggerService, Message, SamplingDecision, SamplingPolicy};

use crate::common::{CountingExporter, PINNED_EPOCH_MS, RecordingExporter, new_test_service, strip_console};

#[test]
fn none_policy_emits_all_level_matched_records() {
  let (svc, cap) = new_test_service(256, LoggerLevel::Info);
  assert_eq!(svc.sampling_policy(), None);
  assert_eq!(svc.sampled_dropped_count(), 0);

  let log = svc.logger("svc:api");
  for _ in 0..100 {
    log.info(vec!["steady".into()]);
    log.debug(vec!["filtered-by-level".into()]);
  }

  assert_eq!(cap.snapshot().len(), 100);
  assert_eq!(svc.history().len(), 100);
  assert_eq!(svc.sampled_dropped_count(), 0);
}

#[test]
fn active_policy_emits_initial_and_every_thereafter() {
  let (svc, cap) = new_test_service(256, LoggerLevel::Info);
  let policy = SamplingPolicy::new(60_000, 3, 5).with_min_level(LoggerLevel::Error.as_u8());
  svc.set_sampling_policy(Some(policy.clone()));
  assert_eq!(svc.sampling_policy(), Some(policy));

  let log = svc.logger("svc:worker");
  for i in 1..=18u64 {
    log.error(vec!["upstream timeout".into(), LogValue::Uint(i)]);
  }

  let msgs = cap.snapshot();
  // Emitted 1-based indices: 1, 2, 3 (initial), then 8, 13, 18 (every 5th thereafter).
  let emitted_ids: Vec<u64> = msgs
    .iter()
    .map(|m| match m.args.get(1) {
      Some(LogValue::Uint(v)) => *v,
      other => panic!("unexpected second arg: {other:?}"),
    })
    .collect();
  assert_eq!(emitted_ids, vec![1, 2, 3, 8, 13, 18]);
  assert_eq!(svc.history().len(), 6);
  assert_eq!(svc.sampled_dropped_count(), 12);

  // Level-filtered records do not count as sampled drops.
  for _ in 0..10 {
    log.debug(vec!["ignored".into()]);
  }
  assert_eq!(svc.sampled_dropped_count(), 12);
}

#[test]
fn thereafter_zero_and_initial_zero_semantics() {
  let (svc, cap) = new_test_service(0, LoggerLevel::Info);
  let log = svc.logger("svc:auth");

  // thereafter == 0 drops all records after initial within a tick.
  svc.set_sampling_policy(Some(SamplingPolicy::new(60_000, 2, 0).with_min_level(LoggerLevel::Warn.as_u8())));
  for _ in 0..20 {
    log.warn(vec!["invalid token".into()]);
  }
  assert_eq!(cap.snapshot().len(), 2);
  assert_eq!(svc.sampled_dropped_count(), 18);

  // initial == 0, thereafter == 0 drops everything.
  cap.clear();
  svc.set_sampling_policy(Some(SamplingPolicy::new(60_000, 0, 0).with_min_level(LoggerLevel::Warn.as_u8())));
  for _ in 0..10 {
    log.warn(vec!["invalid token".into()]);
  }
  assert_eq!(cap.snapshot().len(), 0);
  assert_eq!(svc.sampled_dropped_count(), 28);

  // initial == 0, thereafter == 3 emits 3rd, 6th, 9th.
  cap.clear();
  svc.set_sampling_policy(Some(SamplingPolicy::new(60_000, 0, 3).with_min_level(LoggerLevel::Warn.as_u8())));
  for _ in 0..9 {
    log.warn(vec!["invalid token".into()]);
  }
  assert_eq!(cap.snapshot().len(), 3);
  assert_eq!(svc.sampled_dropped_count(), 34);

  // Disabling sampling restores full emission while preserving dropped count.
  cap.clear();
  svc.set_sampling_policy(None);
  assert_eq!(svc.sampling_policy(), None);
  for _ in 0..5 {
    log.warn(vec!["invalid token".into()]);
  }
  assert_eq!(cap.snapshot().len(), 5);
  assert_eq!(svc.sampled_dropped_count(), 34);
}

#[test]
fn distinct_targets_levels_and_message_keys_do_not_starve_each_other() {
  let (svc, cap) = new_test_service(0, LoggerLevel::Trace);
  svc.set_sampling_policy(Some(SamplingPolicy::new(60_000, 1, 0).with_min_level(LoggerLevel::Error.as_u8())));

  let log_a = svc.logger("svc:alpha");
  let log_b = svc.logger("svc:beta");

  // Distinct targets with identical message.
  for _ in 0..5 {
    log_a.error(vec!["same".into()]);
    log_b.error(vec!["same".into()]);
  }
  assert_eq!(cap.snapshot().len(), 2);

  // Distinct levels on the same target and message.
  cap.clear();
  for _ in 0..5 {
    log_a.warn(vec!["same".into()]);
    log_a.info(vec!["same".into()]);
  }
  assert_eq!(cap.snapshot().len(), 2);

  // Distinct LogValue variants as first message arg.
  cap.clear();
  let distinct_args: Vec<Vec<LogValue>> = vec![
    vec![],
    vec![LogValue::String("msg-1".into())],
    vec![LogValue::String("msg-2".into())],
    vec![LogValue::Int(-7)],
    vec![LogValue::Uint(42)],
    vec![LogValue::Float(1.5)],
    vec![LogValue::Bool(true)],
    vec![LogValue::Null],
    vec![LogValue::Array(vec![LogValue::Uint(1)])],
    vec![LogValue::Object(BTreeMap::from([("k".into(), LogValue::Uint(1))]))],
  ];
  for args in &distinct_args {
    for _ in 0..3 {
      log_a.info(args.clone());
    }
  }
  assert_eq!(cap.snapshot().len(), distinct_args.len());
}

#[test]
fn noisy_target_does_not_cause_queue_drops_for_unrelated_targets() {
  struct BoundedQueueExporter {
    config: ExporterConfig,
    queued: Mutex<Vec<Arc<Message>>>,
    queue_drops: AtomicUsize,
  }

  impl Exporter for BoundedQueueExporter {
    fn config(&self) -> ExporterConfig {
      self.config.clone()
    }

    fn export(&self, msg: &Message) -> Result<(), String> {
      self.export_shared(&Arc::new(msg.clone()))
    }

    fn export_shared(&self, msg: &Arc<Message>) -> Result<(), String> {
      let mut q = self.queued.lock().unwrap();
      if q.len() >= self.config.queue_capacity {
        self.queue_drops.fetch_add(1, Ordering::Relaxed);
        return Ok(());
      }
      q.push(Arc::clone(msg));
      Ok(())
    }
  }

  let svc = LoggerService::with_clock(0, || PINNED_EPOCH_MS);
  if let Some(id) = svc.console_exporter_id() {
    svc.remove_exporter(id);
  }
  svc.refresh_env_log_filter_from(|_| None);

  let default_cfg = ExporterConfig::default();
  let exp = Arc::new(BoundedQueueExporter { config: default_cfg.clone(), queued: Mutex::new(Vec::new()), queue_drops: AtomicUsize::new(0) });
  svc.register_exporter(exp.clone());
  svc.set_sampling_policy(Some(SamplingPolicy::new(60_000, 5, 100).with_min_level(LoggerLevel::Error.as_u8())));

  let noisy = svc.logger("noisy:db");
  let healthy = svc.logger("healthy:api");

  // 20,000 noisy errors would exceed DEFAULT_QUEUE_CAPACITY (4,096) by ~5x without sampling.
  for i in 0..20_000u64 {
    noisy.error(vec!["connection refused".into()]);
    if i % 40 == 0 {
      healthy.info(vec![format!("req-{}", i / 40).into()]);
    }
  }

  assert_eq!(exp.queue_drops.load(Ordering::Relaxed), 0);
  let queued = exp.queued.lock().unwrap();
  let noisy_emitted = queued.iter().filter(|m| m.name.as_ref() == "noisy:db").count();
  let healthy_emitted = queued.iter().filter(|m| m.name.as_ref() == "healthy:api").count();
  // 5 initial + (20_000 - 5) / 100 = 204
  assert_eq!(noisy_emitted, 204);
  assert_eq!(healthy_emitted, 500);
  assert_eq!(svc.sampled_dropped_count(), 20_000 - 204);
  assert!(queued.len() < default_cfg.queue_capacity);
}

#[test]
fn exporter_failure_reports_bypass_sampling() {
  struct FailingExporter {
    fail: AtomicBool,
  }

  impl Exporter for FailingExporter {
    fn config(&self) -> ExporterConfig {
      ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8())
    }

    fn export(&self, _msg: &Message) -> Result<(), String> {
      if self.fail.load(Ordering::Relaxed) { Err("sink-failure".into()) } else { Ok(()) }
    }
  }

  let (svc, cap) = new_test_service(0, LoggerLevel::Info);
  let failing = Arc::new(FailingExporter { fail: AtomicBool::new(false) });
  svc.register_exporter(failing.clone());

  // Exhaust the ("logger", "sink-failure") bucket at Error level with initial=1, thereafter=0.
  svc.set_sampling_policy(Some(SamplingPolicy::new(60_000, 1, 0).with_min_level(LoggerLevel::Error.as_u8())));
  let logger_target = svc.logger("logger");
  logger_target.error(vec!["sink-failure".into()]);
  logger_target.error(vec!["sink-failure".into()]);
  assert_eq!(svc.sampled_dropped_count(), 1);
  cap.clear();

  // Now fail the exporter and log from an unrelated target; the internal failure report
  // has is_report=true and must bypass the already-exhausted ("logger", "sink-failure") bucket.
  failing.fail.store(true, Ordering::Relaxed);
  svc.logger("app:worker").info(vec!["trigger".into()]);

  let msgs = cap.snapshot();
  assert!(msgs.iter().any(|m| m.name.as_ref() == "logger" && m.args.first().and_then(LogValue::as_str) == Some("sink-failure")), "internal failure report was unexpectedly suppressed: {msgs:?}");
}

#[test]
fn sampling_policy_reset_and_clear_via_public_api() {
  let (svc, cap) = new_test_service(0, LoggerLevel::Info);
  svc.set_sampling_policy(Some(SamplingPolicy::new(60_000, 2, 3).with_min_level(LoggerLevel::Warn.as_u8())));
  let log = svc.logger("net:pool");

  // Emit 1, 2, drop 3, 4, emit 5, drop 6.
  for _ in 0..6 {
    log.warn(vec!["retrying".into()]);
  }
  assert_eq!(cap.snapshot().len(), 3);
  assert_eq!(svc.sampled_dropped_count(), 3);

  // Replacing policy creates a fresh sampler window and emits a fresh initial=2 burst.
  cap.clear();
  svc.set_sampling_policy(Some(SamplingPolicy::new(60_000, 2, 3).with_min_level(LoggerLevel::Warn.as_u8())));
  for _ in 0..4 {
    log.warn(vec!["retrying".into()]);
  }
  assert_eq!(cap.snapshot().len(), 2);
  assert_eq!(svc.sampled_dropped_count(), 5);

  // Clearing policy allows everything without incrementing dropped count.
  cap.clear();
  svc.set_sampling_policy(None);
  for _ in 0..3 {
    log.warn(vec!["retrying".into()]);
  }
  assert_eq!(cap.snapshot().len(), 3);
  assert_eq!(svc.sampled_dropped_count(), 5);
}

fn new_clocked_service(level: LoggerLevel) -> (LoggerService, Arc<RecordingExporter>, Arc<std::sync::atomic::AtomicU64>) {
  let now = Arc::new(std::sync::atomic::AtomicU64::new(0));
  let now_cl = Arc::clone(&now);
  let svc = LoggerService::with_clock(0, move || now_cl.load(Ordering::Acquire));
  strip_console(&svc);
  let cap = RecordingExporter::with_level(level);
  svc.register_exporter(cap.clone());
  (svc, cap, now)
}

#[test]
fn tick_ms_zero_and_extreme_timestamps() {
  let (svc, cap, now) = new_clocked_service(LoggerLevel::Info);
  let log = svc.logger("svc:edge");
  let emit = |ts: u64| {
    now.store(ts, Ordering::Release);
    let before = cap.snapshot().len();
    log.info(vec![LogValue::from("edge")]);
    cap.snapshot().len() > before
  };

  // tick_ms == 0 with initial > 0 allows all records across repeated and extreme timestamps.
  svc.set_sampling_policy(Some(SamplingPolicy::new(0, 1, 0)));
  for ts in [0, 0, 1, u64::MAX / 2, u64::MAX] {
    assert!(emit(ts));
  }
  assert_eq!(svc.sampled_dropped_count(), 0);

  // tick_ms == 0 with initial == 0, thereafter == 0 drops all records across repeated and extreme timestamps.
  cap.clear();
  svc.set_sampling_policy(Some(SamplingPolicy::new(0, 0, 0)));
  for ts in [0, 0, u64::MAX] {
    assert!(!emit(ts));
  }
  assert_eq!(cap.snapshot().len(), 0);
  assert_eq!(svc.sampled_dropped_count(), 3);

  // Non-zero tick_ms handles 0 and u64::MAX without overflow.
  svc.set_sampling_policy(Some(SamplingPolicy::new(1_000, 1, 0)));
  assert!(emit(0));
  assert!(!emit(0));
  assert!(emit(u64::MAX));
  assert_eq!(svc.sampled_dropped_count(), 4);

  // Verify policy reset and re-application with min_level=Warn, initial=1, thereafter=0.
  cap.clear();
  svc.set_sampling_policy(Some(SamplingPolicy::new(60_000, 1, 0).with_min_level(LoggerLevel::Warn.as_u8())));
  log.warn(vec!["edge".into()]);
  log.warn(vec!["edge".into()]);
  assert_eq!(cap.snapshot().len(), 1);
  assert_eq!(svc.sampled_dropped_count(), 5);
}

#[test]
fn tick_window_rollover_deterministic() {
  let (svc, cap, now) = new_clocked_service(LoggerLevel::Info);
  svc.set_sampling_policy(Some(SamplingPolicy::new(1_000, 2, 3).with_min_level(LoggerLevel::Warn.as_u8())));
  let log = svc.logger("net:pool");
  let emit = |ts: u64| {
    now.store(ts, Ordering::Release);
    let before = cap.snapshot().len();
    log.warn(vec![LogValue::from("retrying")]);
    cap.snapshot().len() > before
  };

  let t0: Vec<bool> = (0..5).map(|_| emit(10_000)).collect();
  assert_eq!(t0, vec![true, true, false, false, true]);
  assert_eq!(svc.sampled_dropped_count(), 2);

  assert!(!emit(10_999));
  assert_eq!(svc.sampled_dropped_count(), 3);

  let t1: Vec<bool> = (0..4).map(|_| emit(11_000)).collect();
  assert_eq!(t1, vec![true, true, false, false]);
  assert_eq!(svc.sampled_dropped_count(), 5);

  let t2: Vec<bool> = (0..3).map(|_| emit(12_500)).collect();
  assert_eq!(t2, vec![true, true, false]);
  assert_eq!(svc.sampled_dropped_count(), 6);

  svc.set_sampling_policy(None);
  assert!(emit(12_500));
  assert_eq!(svc.sampled_dropped_count(), 6);
}

#[test]
fn backward_clock_skew_and_epoch_wraparound() {
  let (svc, cap, now) = new_clocked_service(LoggerLevel::Info);
  svc.set_sampling_policy(Some(SamplingPolicy::new(1_000, 2, 0).with_min_level(LoggerLevel::Warn.as_u8())));
  let emit = |target: &str, msg: &str, ts: u64| {
    now.store(ts, Ordering::Release);
    let before = cap.snapshot().len();
    svc.logger(target).warn(vec![LogValue::from(msg)]);
    cap.snapshot().len() > before
  };

  assert!(emit("net:skew", "skew", 11_000));
  assert!(emit("net:skew", "skew", 11_000));
  assert!(!emit("net:skew", "skew", 11_000));

  // Backward skew must not rewind or re-trigger initial burst.
  assert!(!emit("net:skew", "skew", 10_500));
  assert!(!emit("net:skew", "skew", 11_000));

  // 20-bit window wraparound (WINDOW_MASK = (1 << 20) - 1 -> 0) and 32-bit epoch wraparound.
  let last_window_ms = ((1u64 << 20) - 1) * 1_000;
  let wrapped_window_ms = (1u64 << 20) * 1_000;
  assert!(emit("net:wrap", "wrap", last_window_ms));
  assert!(emit("net:wrap", "wrap", last_window_ms));
  assert!(!emit("net:wrap", "wrap", last_window_ms));

  assert!(emit("net:wrap", "wrap", wrapped_window_ms));
  assert!(emit("net:wrap", "wrap", wrapped_window_ms));
  assert!(!emit("net:wrap", "wrap", wrapped_window_ms));
  assert!(!emit("net:wrap", "wrap", last_window_ms));

  let last_u32_ms = u64::from(u32::MAX) * 1_000;
  let wrapped_u32_ms = (u64::from(u32::MAX) + 1) * 1_000;
  assert!(emit("net:u32", "u32-wrap", last_u32_ms));
  assert!(emit("net:u32", "u32-wrap", last_u32_ms));
  assert!(!emit("net:u32", "u32-wrap", last_u32_ms));
  assert!(emit("net:u32", "u32-wrap", wrapped_u32_ms));
  assert!(emit("net:u32", "u32-wrap", wrapped_u32_ms));
  assert!(!emit("net:u32", "u32-wrap", wrapped_u32_ms));
  assert!(!emit("net:u32", "u32-wrap", last_u32_ms));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_tick_rollover_exact_per_window_totals() {
  use std::sync::Barrier;

  let (svc, cap, now) = new_clocked_service(LoggerLevel::Info);
  let tick_ms = 1_000u64;
  let initial = 3u32;
  let thereafter = 5u32;
  svc.set_sampling_policy(Some(SamplingPolicy::new(tick_ms, initial, thereafter).with_min_level(LoggerLevel::Error.as_u8())));

  let threads = 8usize;
  let windows = 64usize;
  let per_thread_per_window = 20usize;
  let total_per_window = threads * per_thread_per_window;
  let expected_allowed_per_window = (initial as usize) + (total_per_window - initial as usize) / (thereafter as usize);

  let barrier = Arc::new(Barrier::new(threads));
  let per_window_allowed: Arc<Vec<AtomicUsize>> = Arc::new((0..windows).map(|_| AtomicUsize::new(0)).collect());

  let handles: Vec<_> = (0..threads)
    .map(|tid| {
      let (svc, cap, now, barrier, allowed) = (svc.clone(), Arc::clone(&cap), Arc::clone(&now), Arc::clone(&barrier), Arc::clone(&per_window_allowed));
      std::thread::spawn(move || {
        let log = svc.logger("concurrent:rollover");
        for w in 0..windows {
          if tid == 0 {
            cap.clear();
            now.store(((w as u64) + 1) * tick_ms, Ordering::Release);
          }
          barrier.wait();
          for _ in 0..per_thread_per_window {
            log.error(vec![LogValue::from("rollover-storm")]);
          }
          barrier.wait();
          if tid == 0 {
            allowed[w].store(cap.snapshot().len(), Ordering::Relaxed);
          }
          barrier.wait();
        }
      })
    })
    .collect();

  for h in handles {
    h.join().unwrap();
  }

  for (w, count) in per_window_allowed.iter().enumerate() {
    assert_eq!(count.load(Ordering::Relaxed), expected_allowed_per_window, "window {w} had unexpected allowed count");
  }
  let expected_total_dropped = (windows * (total_per_window - expected_allowed_per_window)) as u64;
  assert_eq!(svc.sampled_dropped_count(), expected_total_dropped);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_sampling_exact_window_totals() {
  use std::sync::Barrier;

  let (svc, cap) = new_test_service(0, LoggerLevel::Info);
  let initial = 3u32;
  let thereafter = 5u32;
  svc.set_sampling_policy(Some(SamplingPolicy::new(60_000, initial, thereafter).with_min_level(LoggerLevel::Error.as_u8())));

  let threads = 8usize;
  let per_thread = 20usize;
  let total = threads * per_thread;
  let expected_allowed = (initial as usize) + (total - initial as usize) / (thereafter as usize);

  let barrier = Arc::new(Barrier::new(threads));
  let handles: Vec<_> = (0..threads)
    .map(|_| {
      let (svc, barrier) = (svc.clone(), Arc::clone(&barrier));
      std::thread::spawn(move || {
        let log = svc.logger("concurrent:rollover");
        barrier.wait();
        for _ in 0..per_thread {
          log.error(vec!["rollover-storm".into()]);
        }
      })
    })
    .collect();

  for h in handles {
    h.join().unwrap();
  }

  assert_eq!(cap.snapshot().len(), expected_allowed);
  assert_eq!(svc.sampled_dropped_count(), (total - expected_allowed) as u64);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_sampling_and_runtime_policy_updates() {
  use std::sync::Barrier;

  let (svc, cap) = new_test_service(0, LoggerLevel::Info);
  svc.set_sampling_policy(Some(SamplingPolicy::new(60_000, 10, 5).with_min_level(LoggerLevel::Error.as_u8())));

  // Phase 1: Fixed policy under 8-thread contention on the same key.
  let threads = 8usize;
  let per_thread = 250usize;
  let total = (threads * per_thread) as u64;
  let barrier = Arc::new(Barrier::new(threads));

  let handles: Vec<_> = (0..threads)
    .map(|_| {
      let (svc, b) = (svc.clone(), Arc::clone(&barrier));
      std::thread::spawn(move || {
        let log = svc.logger("concurrent:hot");
        b.wait();
        for _ in 0..per_thread {
          log.error(vec!["storm".into()]);
        }
      })
    })
    .collect();
  for h in handles {
    h.join().unwrap();
  }

  let emitted = cap.snapshot().len() as u64;
  let dropped = svc.sampled_dropped_count();
  assert_eq!(emitted + dropped, total);
  // 10 initial + (2000 - 10) / 5 = 408
  assert_eq!(emitted, 408);
  assert_eq!(dropped, total - 408);

  // Phase 2: Concurrent runtime policy swaps while logging threads run.
  let swap_barrier = Arc::new(Barrier::new(threads + 1));
  let mut workers = Vec::with_capacity(threads);
  for t in 0..threads {
    let (svc, b) = (svc.clone(), Arc::clone(&swap_barrier));
    workers.push(std::thread::spawn(move || {
      let log = svc.logger(format!("concurrent:swap:{t}"));
      b.wait();
      for i in 0..200u64 {
        log.info(vec!["heartbeat".into(), LogValue::Uint(i)]);
      }
    }));
  }

  let updater_svc = svc.clone();
  let updater = std::thread::spawn(move || {
    swap_barrier.wait();
    for step in 0..40u32 {
      let next = match step % 3 {
        0 => Some(SamplingPolicy::new(60_000, 1, 0)),
        1 => Some(SamplingPolicy::new(60_000, 5, 2)),
        _ => None,
      };
      updater_svc.set_sampling_policy(next);
    }
    let final_policy = SamplingPolicy::new(5_000, 3, 10);
    updater_svc.set_sampling_policy(Some(final_policy.clone()));
    final_policy
  });

  for w in workers {
    w.join().unwrap();
  }
  let final_policy = updater.join().unwrap();
  assert_eq!(svc.sampling_policy(), Some(final_policy));
}

#[test]
fn default_policy_exempts_error_and_warn_and_supports_opt_in_min_level() {
  let (svc, cap) = new_test_service(0, LoggerLevel::Trace);
  let policy = SamplingPolicy::new(60_000, 1, 0);
  assert_eq!(policy.min_level, LoggerLevel::Info.as_u8());
  assert_eq!(SamplingPolicy::default().min_level, LoggerLevel::Info.as_u8());
  svc.set_sampling_policy(Some(policy));

  let log = svc.logger("svc:critical");
  for _ in 0..10 {
    log.error(vec!["disk full".into()]);
    log.warn(vec!["high latency".into()]);
    log.info(vec!["request ok".into()]);
    log.debug(vec!["cache hit".into()]);
    log.trace(vec!["step".into()]);
  }

  // Error (10) and Warn (10) are never sampled; Info/Debug/Trace emit 1 each (3 total), dropping 27.
  assert_eq!(cap.snapshot().len(), 23);
  assert_eq!(svc.sampled_dropped_count(), 27);

  // Lowering min_level to Warn exempts Error while sampling Warn and above.
  cap.clear();
  svc.set_sampling_policy(Some(SamplingPolicy::new(60_000, 1, 0).with_min_level(LoggerLevel::Warn.as_u8())));
  for _ in 0..5 {
    log.error(vec!["disk full".into()]);
    log.warn(vec!["high latency".into()]);
    log.info(vec!["request ok".into()]);
  }
  assert_eq!(cap.snapshot().len(), 7);
  assert_eq!(svc.sampled_dropped_count(), 27 + 8);

  // Serde deserialization without `min_level` defaults to LoggerLevel::Info.
  let decoded: SamplingPolicy = serde_json::from_str(r#"{"tick_ms":1000,"initial":5,"thereafter":10}"#).unwrap();
  assert_eq!(decoded, SamplingPolicy::new(1_000, 5, 10));
  assert_eq!(decoded.min_level, LoggerLevel::Info.as_u8());
}

#[test]
fn equal_length_array_and_object_keys_hash_distinctly() {
  let (svc, cap) = new_test_service(0, LoggerLevel::Info);
  svc.set_sampling_policy(Some(SamplingPolicy::new(60_000, 1, 0)));
  let log = svc.logger("svc:structured");

  let arrays: Vec<LogValue> = vec![
    LogValue::Array(vec![LogValue::Uint(1), LogValue::Uint(2)]),
    LogValue::Array(vec![LogValue::Uint(1), LogValue::Uint(3)]),
    LogValue::Array(vec![LogValue::String("a".into()), LogValue::String("b".into())]),
    LogValue::Array(vec![LogValue::String("a".into()), LogValue::String("c".into())]),
    LogValue::Array(vec![LogValue::Array(vec![LogValue::Int(1)]), LogValue::Array(vec![LogValue::Int(2)])]),
    LogValue::Array(vec![LogValue::Array(vec![LogValue::Int(1)]), LogValue::Array(vec![LogValue::Int(9)])]),
  ];
  let objects: Vec<LogValue> = vec![
    LogValue::Object(BTreeMap::from([("a".into(), LogValue::Uint(1)), ("b".into(), LogValue::Uint(2))])),
    LogValue::Object(BTreeMap::from([("a".into(), LogValue::Uint(1)), ("b".into(), LogValue::Uint(3))])),
    LogValue::Object(BTreeMap::from([("a".into(), LogValue::Uint(1)), ("c".into(), LogValue::Uint(2))])),
    LogValue::Object(BTreeMap::from([("x".into(), LogValue::String("one".into())), ("y".into(), LogValue::Bool(true))])),
    LogValue::Object(BTreeMap::from([("x".into(), LogValue::String("two".into())), ("y".into(), LogValue::Bool(true))])),
  ];

  for v in arrays.iter().chain(objects.iter()) {
    for _ in 0..4 {
      log.info(vec![v.clone()]);
    }
  }

  let expected_keys = arrays.len() + objects.len();
  assert_eq!(cap.snapshot().len(), expected_keys);
  assert_eq!(svc.sampled_dropped_count(), (expected_keys * 3) as u64);
}

#[test]
fn two_way_set_saturation_fails_open_without_cross_key_suppression() {
  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);
  let counter = CountingExporter::with_level(LoggerLevel::Info);
  svc.register_exporter(counter.clone());
  svc.set_sampling_policy(Some(SamplingPolicy::new(60_000, 1, 0)));

  let log = svc.logger("svc:cardinality");
  // 12,000 distinct keys > 8,192 total slots (4,096 x 2 ways), guaranteeing thousands of 2-way set collisions.
  const DISTINCT_KEYS: usize = 12_000;
  for i in 0..DISTINCT_KEYS {
    log.info(vec![LogValue::Uint(i as u64)]);
  }

  // Every distinct key must be emitted on its first occurrence (fail open on saturated sets).
  assert_eq!(counter.count(), DISTINCT_KEYS);
  assert_eq!(svc.sampled_dropped_count(), 0);
}

#[test]
fn counter_folding_preserves_exact_thereafter_periodicity_past_20bit_max() {
  let svc = LoggerService::with_buffer_capacity(0);
  strip_console(&svc);
  let counter = CountingExporter::with_level(LoggerLevel::Info);
  svc.register_exporter(counter.clone());

  let initial = 3u32;
  let thereafter = 7u32;
  svc.set_sampling_policy(Some(SamplingPolicy::new(600_000, initial, thereafter)));
  let log = svc.logger("svc:folding");

  // Cross the 20-bit counter max (1_048_575) by 45 records to exercise folding modulo `thereafter`.
  const TOTAL: usize = (1 << 20) + 44;
  for _ in 0..TOTAL {
    log.info(vec![LogValue::Uint(42)]);
  }

  let expected_emitted = (initial as usize) + (TOTAL - initial as usize) / (thereafter as usize);
  assert_eq!(counter.count(), expected_emitted);
  assert_eq!(svc.sampled_dropped_count(), (TOTAL - expected_emitted) as u64);
}

#[test]
fn idle_gaps_across_half_epoch_and_full_epoch_do_not_blackout_or_block_eviction() {
  use std::sync::atomic::AtomicU64;

  let clock = Arc::new(AtomicU64::new(0));
  let clock_clone = Arc::clone(&clock);
  let svc = LoggerService::with_clock(0, move || clock_clone.load(Ordering::Relaxed));
  strip_console(&svc);
  let cap = RecordingExporter::with_level(LoggerLevel::Info);
  svc.register_exporter(cap.clone());

  let tick_ms = 1_000u64;
  svc.set_sampling_policy(Some(SamplingPolicy::new(tick_ms, 1, 0)));
  let log = svc.logger("svc:idle-gap");

  // 1. Matched key must reset cleanly across half-epoch (524,288), full-epoch (1,048,576),
  //    intermediate (700,000), and >32-bit (u32::MAX) idle gaps without saturated-window blackouts.
  let gaps_in_ticks: [u64; 5] = [0, 524_288, 1_048_576, 700_000, u64::from(u32::MAX)];
  let mut cur_tick = 0u64;
  for (step, &gap) in gaps_in_ticks.iter().enumerate() {
    cur_tick += gap;
    clock.store(cur_tick * tick_ms, Ordering::Relaxed);
    cap.clear();

    log.info(vec!["steady-key".into()]);
    log.info(vec!["steady-key".into()]);
    assert_eq!(cap.snapshot().len(), 1, "step {step} (gap={gap} ticks): matched key must emit once and suppress duplicate");
  }

  // Backward clock skew after a large jump must still not re-trigger the initial burst.
  clock.store((cur_tick - 10) * tick_ms, Ordering::Relaxed);
  cap.clear();
  log.info(vec!["steady-key".into()]);
  assert_eq!(cap.snapshot().len(), 0, "backward skew must not re-trigger initial burst");

  // 2. Unmatched keys must evict stale slots after half-epoch and full-epoch idle gaps
  //    instead of failing open due to blocked eviction.
  let mut base_tick = cur_tick + 10;
  for (label, gap) in [("half-epoch", 524_288u64), ("full-epoch", 1_048_576u64)] {
    clock.store(base_tick * tick_ms, Ordering::Relaxed);
    // Saturate all 4,096 x 2 = 8,192 slots with distinct keys at `base_tick`.
    for i in 0..20_000u64 {
      log.info(vec![format!("stale-{label}-{i}").into()]);
    }

    base_tick += gap;
    clock.store(base_tick * tick_ms, Ordering::Relaxed);
    cap.clear();

    // A brand-new key must evict a stale slot and enforce initial=1, thereafter=0 (1 emit, 4 drops).
    for _ in 0..5 {
      log.info(vec![format!("fresh-{label}").into()]);
    }
    assert_eq!(cap.snapshot().len(), 1, "{label} gap ({gap} ticks): stale slots must be evicted so new key is sampled, not failed open");
  }
}

#[test]
fn tick_ms_zero_with_initial_zero_and_thereafter_gt_one_emits_periodically() {
  let (svc, cap, now) = new_clocked_service(LoggerLevel::Info);
  let log = svc.logger("svc:zero-tick-periodic");

  // initial == 0, thereafter == 3 with tick_ms == 0 must emit 3rd, 6th, 9th (not silently drop all).
  svc.set_sampling_policy(Some(SamplingPolicy::new(0, 0, 3)));
  let timestamps = [0u64, 1, 500, 1_000, 999_999, u64::MAX / 2, u64::MAX - 1, u64::MAX, 42];
  for (idx, &ts) in timestamps.iter().enumerate() {
    now.store(ts, Ordering::Release);
    log.info(vec!["periodic".into(), LogValue::Uint((idx + 1) as u64)]);
  }
  let emitted: Vec<u64> = cap
    .snapshot()
    .iter()
    .map(|m| match m.args.get(1) {
      Some(LogValue::Uint(v)) => *v,
      other => panic!("unexpected second arg: {other:?}"),
    })
    .collect();
  assert_eq!(emitted, vec![3, 6, 9]);
  assert_eq!(svc.sampled_dropped_count(), 6);

  // initial == 0, thereafter == 1 with tick_ms == 0 emits every record.
  cap.clear();
  svc.set_sampling_policy(Some(SamplingPolicy::new(0, 0, 1)));
  for i in 0..5u64 {
    now.store(i, Ordering::Release);
    log.info(vec!["every-one".into()]);
  }
  assert_eq!(cap.snapshot().len(), 5);
  assert_eq!(svc.sampled_dropped_count(), 6);
}

#[test]
fn sampler_hasher_eight_byte_chunk_boundaries_and_nul_padding() {
  let (svc, cap) = new_test_service(0, LoggerLevel::Info);
  svc.set_sampling_policy(Some(SamplingPolicy::new(60_000, 1, 0)));
  let log = svc.logger("svc:chunk");

  // Lengths spanning 0, 1, 7, 8, 9, 15, 16, 17, 23, 24, 25 plus NUL-padded tail pairs
  // that would collide if write_bytes omitted the length prefix or dropped tail bytes.
  let mut distinct_strs: Vec<String> = [0usize, 1, 7, 8, 9, 15, 16, 17, 23, 24, 25].into_iter().map(|n| "a".repeat(n)).collect();
  distinct_strs.extend(["\0", "\0\0\0\0\0\0\0", "\0\0\0\0\0\0\0\0", "abcdefg", "abcdefg\0", "12345678", "12345678\0", "123456789012345", "123456789012345\0"].into_iter().map(str::to_owned));

  // Single-byte flips at every 8-byte chunk boundary (0, 7, 8, 15, 16, 23, 24).
  let base = b"0123456789abcdef012345678";
  distinct_strs.push(String::from_utf8(base.to_vec()).unwrap());
  for pos in [0usize, 7, 8, 15, 16, 23, 24] {
    let mut mutated = base.to_vec();
    mutated[pos] ^= 1;
    distinct_strs.push(String::from_utf8(mutated).unwrap());
  }

  // Exercise both first_arg string hashing and target name hashing across chunk boundaries.
  for s in &distinct_strs {
    for _ in 0..3 {
      log.info(vec![LogValue::String(s.clone())]);
    }
  }
  assert_eq!(cap.snapshot().len(), distinct_strs.len());
  assert_eq!(svc.sampled_dropped_count(), (distinct_strs.len() * 2) as u64);

  cap.clear();
  for s in &distinct_strs {
    let tlog = svc.logger(s.as_str());
    for _ in 0..2 {
      tlog.info(vec![LogValue::Uint(99)]);
    }
  }
  assert_eq!(cap.snapshot().len(), distinct_strs.len());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn sampler_concurrent_cas_eviction_across_stale_ways() {
  use std::sync::Barrier;

  let (svc, cap, now) = new_clocked_service(LoggerLevel::Info);
  let tick_ms = 1_000u64;
  svc.set_sampling_policy(Some(SamplingPolicy::new(tick_ms, 2, 4)));

  // Saturate all 4,096 x 2 = 8,192 slots at window 1 so every set has stale entries in both ways.
  now.store(tick_ms, Ordering::Release);
  let seed_log = svc.logger("svc:evict:seed");
  for i in 0..20_000u64 {
    seed_log.info(vec![LogValue::Uint(i)]);
  }

  // Advance to window 2 and race 8 threads on shared fresh keys to force concurrent CAS eviction
  // (UPDATING_BIT contention + stale slot0/slot1 replacement).
  now.store(2 * tick_ms, Ordering::Release);
  cap.clear();

  const THREADS: usize = 8;
  const KEYS: usize = 16;
  const PER_KEY_PER_THREAD: usize = 10;
  let barrier = Arc::new(Barrier::new(THREADS));

  let handles: Vec<_> = (0..THREADS)
    .map(|_| {
      let (svc, b) = (svc.clone(), Arc::clone(&barrier));
      std::thread::spawn(move || {
        let log = svc.logger("svc:evict:fresh");
        b.wait();
        for _ in 0..PER_KEY_PER_THREAD {
          for k in 0..KEYS {
            log.info(vec![LogValue::String(format!("fresh-evict-key-{k:02}"))]);
          }
        }
      })
    })
    .collect();
  for h in handles {
    h.join().unwrap();
  }

  // Each of the 16 keys receives 80 events with initial=2, thereafter=4 -> 2 + (80 - 2) / 4 = 21 emitted.
  let expected_per_key = 2 + (THREADS * PER_KEY_PER_THREAD - 2) / 4;
  let mut per_key = BTreeMap::<String, usize>::new();
  for m in cap.snapshot() {
    if let Some(LogValue::String(k)) = m.args.first() {
      *per_key.entry(k.clone()).or_default() += 1;
    }
  }
  assert_eq!(per_key.len(), KEYS);
  for (k, count) in per_key {
    assert_eq!(count, expected_per_key, "key {k} had unexpected emission count after concurrent CAS eviction");
  }
}

#[test]
fn tick_ms_divisor_edge_values_match_exact_integer_division() {
  let (svc, cap, now) = new_clocked_service(LoggerLevel::Info);
  let log = svc.logger("svc:div");
  let emit = |ts: u64| {
    now.store(ts, Ordering::Release);
    let before = cap.snapshot().len();
    log.info(vec![LogValue::from("tick-edge")]);
    cap.snapshot().len() > before
  };

  // Covers tick_ms == 1 (shift 0), powers of two (2, 64, 1024, 1<<63),
  // odd/non-power-of-two MulShift and MulAddShift cases (3, 5, 7, 11, 13, 1000, 60_000),
  // and extreme upper-bound values (u64::MAX / 2, u64::MAX - 1, u64::MAX).
  let tick_values: [u64; 15] = [1, 2, 3, 5, 7, 11, 13, 64, 1_000, 1_024, 60_000, 1u64 << 63, u64::MAX / 2, u64::MAX - 1, u64::MAX];
  for tick_ms in tick_values {
    cap.clear();
    svc.set_sampling_policy(Some(SamplingPolicy::new(tick_ms, 1, 0)));

    // Window 0: ts = 0 emits, ts = tick_ms - 1 stays in window 0 and drops (for tick_ms > 1).
    assert!(emit(0), "tick_ms={tick_ms}: ts=0 must emit");
    assert!(!emit(0), "tick_ms={tick_ms}: repeated ts=0 must drop");
    if tick_ms > 1 {
      assert!(!emit(tick_ms - 1), "tick_ms={tick_ms}: ts=tick_ms-1 must stay in window 0");
    }

    // Window 1: ts = tick_ms rolls over and emits.
    assert!(emit(tick_ms), "tick_ms={tick_ms}: ts=tick_ms must roll over to window 1");
    assert!(!emit(tick_ms), "tick_ms={tick_ms}: repeated ts=tick_ms must drop");

    // Window 2 when 2 * tick_ms does not overflow u64.
    if let Some(two_ticks) = tick_ms.checked_mul(2) {
      assert!(!emit(two_ticks - 1), "tick_ms={tick_ms}: ts=2*tick_ms-1 must stay in window 1");
      assert!(emit(two_ticks), "tick_ms={tick_ms}: ts=2*tick_ms must roll over to window 2");
    }

    // Highest window near u64::MAX: verify exact boundary between max_w - 1, max_w, and u64::MAX.
    let max_w = u64::MAX / tick_ms;
    if max_w >= 3 {
      let boundary = max_w * tick_ms;
      assert!(emit(boundary - 1), "tick_ms={tick_ms}: ts=max_w*tick_ms-1 must enter window max_w-1");
      assert!(!emit(boundary - 1), "tick_ms={tick_ms}: repeated ts=max_w*tick_ms-1 must drop");
      assert!(emit(boundary), "tick_ms={tick_ms}: ts=max_w*tick_ms must roll over to window max_w");
      assert!(!emit(u64::MAX), "tick_ms={tick_ms}: ts=u64::MAX must stay in window max_w");
    } else if tick_ms < u64::MAX {
      assert!(!emit(u64::MAX), "tick_ms={tick_ms}: ts=u64::MAX must stay in window 1");
    }
  }
}

#[test]
fn thereafter_divisibility_edge_values_match_modulo() {
  let (svc, cap) = new_test_service(0, LoggerLevel::Info);
  let log = svc.logger("svc:thereafter");

  let initial = 3u32;
  for thereafter in [0u32, 1, 2, 3, 5, 7, 16, 100] {
    cap.clear();
    svc.set_sampling_policy(Some(SamplingPolicy::new(60_000, initial, thereafter)));
    let total = 250u32;
    for i in 1..=total {
      log.info(vec![LogValue::from("div-check"), LogValue::Uint(u64::from(i))]);
    }
    let emitted: Vec<u32> = cap
      .snapshot()
      .iter()
      .map(|m| match m.args.get(1) {
        Some(LogValue::Uint(v)) => *v as u32,
        other => panic!("unexpected arg: {other:?}"),
      })
      .collect();
    let expected: Vec<u32> = (1..=total).filter(|&n| n <= initial || (thereafter > 0 && (n - initial).is_multiple_of(thereafter))).collect();
    assert_eq!(emitted, expected, "thereafter={thereafter} diverged from exact divisibility");
  }

  // Large thereafter values (including u32::MAX / 2 and u32::MAX) must not falsely match small offsets.
  for thereafter in [1_000u32, u32::MAX / 2, u32::MAX] {
    cap.clear();
    svc.set_sampling_policy(Some(SamplingPolicy::new(60_000, initial, thereafter)));
    for i in 1..=(initial + 20) {
      log.info(vec![LogValue::from("div-large"), LogValue::Uint(u64::from(i))]);
    }
    assert_eq!(cap.snapshot().len(), initial as usize, "thereafter={thereafter} must only emit initial burst for small offsets");
  }
}

#[test]
fn sampling_hook_receives_per_target_and_per_level_decisions() {
  let (svc, cap) = new_test_service(0, LoggerLevel::Debug);
  let events: Arc<Mutex<Vec<(String, u8, SamplingDecision)>>> = Arc::new(Mutex::new(Vec::new()));
  let events_cl = Arc::clone(&events);

  let policy = SamplingPolicy::new(60_000, 2, 3).with_hook(move |target, level, decision| {
    events_cl.lock().unwrap().push((target.to_owned(), level, decision));
  });
  assert!(policy.has_hook());
  assert!(!SamplingPolicy::new(60_000, 2, 3).has_hook());
  svc.set_sampling_policy(Some(policy.clone()));
  assert_eq!(svc.sampling_policy(), Some(policy.clone()));

  // Serde ignores the hook and round-trips numeric fields cleanly.
  let encoded = serde_json::to_string(&policy).unwrap();
  let decoded: SamplingPolicy = serde_json::from_str(&encoded).unwrap();
  assert!(!decoded.has_hook());
  assert_eq!(decoded, SamplingPolicy::new(60_000, 2, 3));

  let api = svc.logger("svc:api");
  let worker = svc.logger("svc:worker");

  // Error/Warn are below default min_level (Info) and must NOT invoke the hook;
  // Trace is filtered by exporter level (Debug) and must NOT invoke the hook.
  api.error(vec!["exempt-error".into()]);
  api.warn(vec!["exempt-warn".into()]);
  api.trace(vec!["filtered-trace".into()]);
  assert!(events.lock().unwrap().is_empty());

  // Info on svc:api: 1=Emit, 2=Emit, 3=Drop, 4=Drop, 5=Emit, 6=Drop.
  for _ in 0..6 {
    api.info(vec!["req".into()]);
  }
  // Debug on svc:worker: 1=Emit, 2=Emit, 3=Drop.
  for _ in 0..3 {
    worker.debug(vec!["tick".into()]);
  }

  assert_eq!(cap.snapshot().len(), 2 + 3 + 2);
  let recorded = events.lock().unwrap().clone();
  assert_eq!(
    recorded,
    vec![
      ("svc:api".into(), LoggerLevel::Info.as_u8(), SamplingDecision::Emitted),
      ("svc:api".into(), LoggerLevel::Info.as_u8(), SamplingDecision::Emitted),
      ("svc:api".into(), LoggerLevel::Info.as_u8(), SamplingDecision::Dropped),
      ("svc:api".into(), LoggerLevel::Info.as_u8(), SamplingDecision::Dropped),
      ("svc:api".into(), LoggerLevel::Info.as_u8(), SamplingDecision::Emitted),
      ("svc:api".into(), LoggerLevel::Info.as_u8(), SamplingDecision::Dropped),
      ("svc:worker".into(), LoggerLevel::Debug.as_u8(), SamplingDecision::Emitted),
      ("svc:worker".into(), LoggerLevel::Debug.as_u8(), SamplingDecision::Emitted),
      ("svc:worker".into(), LoggerLevel::Debug.as_u8(), SamplingDecision::Dropped),
    ]
  );
}

#[test]
fn sampling_hook_reentrant_logging_does_not_recurse() {
  let (svc, cap) = new_test_service(0, LoggerLevel::Info);
  let hook_calls = Arc::new(AtomicUsize::new(0));
  let hook_calls_cl = Arc::clone(&hook_calls);
  let svc_cl = svc.clone();

  let policy = SamplingPolicy::new(60_000, 1, 0).with_hook(move |target, _level, decision| {
    hook_calls_cl.fetch_add(1, Ordering::Relaxed);
    if decision == SamplingDecision::Dropped {
      svc_cl.logger("metrics:sampler").info(vec![format!("dropped:{target}").into()]);
    }
  });
  svc.set_sampling_policy(Some(policy));

  let log = svc.logger("svc:reentrant");
  log.info(vec!["burst".into()]);
  log.info(vec!["burst".into()]);

  // First call emits (hook=1), second call drops (hook=2) and logs re-entrantly without re-invoking hook.
  assert_eq!(hook_calls.load(Ordering::Relaxed), 2);
  let msgs = cap.snapshot();
  assert_eq!(msgs.len(), 2);
  assert_eq!(msgs[0].name.as_ref(), "svc:reentrant");
  assert_eq!(msgs[1].name.as_ref(), "metrics:sampler");
}

#[test]
fn overflow_past_20bit_counter_never_fails_open_for_large_initial_or_thereafter() {
  const COUNT_MAX: u32 = (1 << 20) - 1;

  // 1. initial > COUNT_MAX with thereafter == 0: must saturate in u64 overflow counter, never fail open.
  {
    let svc = LoggerService::with_buffer_capacity(0);
    strip_console(&svc);
    let counter = CountingExporter::with_level(LoggerLevel::Info);
    svc.register_exporter(counter.clone());

    let initial = COUNT_MAX + 5;
    svc.set_sampling_policy(Some(SamplingPolicy::new(600_000, initial, 0)));
    let log = svc.logger("svc:overflow-initial");
    let total = (initial as usize) + 25;
    for _ in 0..total {
      log.info(vec![LogValue::Uint(1)]);
    }
    assert_eq!(counter.count(), initial as usize);
    assert_eq!(svc.sampled_dropped_count(), 25);
  }

  // 2. initial > COUNT_MAX with thereafter > 0: must continue exact periodic sampling past 20-bit boundary.
  {
    let svc = LoggerService::with_buffer_capacity(0);
    strip_console(&svc);
    let counter = CountingExporter::with_level(LoggerLevel::Info);
    svc.register_exporter(counter.clone());

    let initial = COUNT_MAX + 3;
    let thereafter = 7u32;
    svc.set_sampling_policy(Some(SamplingPolicy::new(600_000, initial, thereafter)));
    let log = svc.logger("svc:overflow-initial-periodic");
    let extra = 21usize; // exactly 3 periodic emissions
    let total = (initial as usize) + extra;
    for _ in 0..total {
      log.info(vec![LogValue::Uint(2)]);
    }
    let expected = (initial as usize) + extra / (thereafter as usize);
    assert_eq!(counter.count(), expected);
    assert_eq!(svc.sampled_dropped_count(), (total - expected) as u64);
  }

  // 3. initial == 1 with thereafter > COUNT_MAX: must emit record 1 and record (1 + thereafter) only.
  {
    let svc = LoggerService::with_buffer_capacity(0);
    strip_console(&svc);
    let counter = CountingExporter::with_level(LoggerLevel::Info);
    svc.register_exporter(counter.clone());

    let initial = 1u32;
    let thereafter = COUNT_MAX + 8;
    svc.set_sampling_policy(Some(SamplingPolicy::new(600_000, initial, thereafter)));
    let log = svc.logger("svc:overflow-thereafter");
    let total = (initial as usize) + (thereafter as usize) + 10;
    for _ in 0..total {
      log.info(vec![LogValue::Uint(3)]);
    }
    assert_eq!(counter.count(), 2);
    assert_eq!(svc.sampled_dropped_count(), (total - 2) as u64);
  }
}
