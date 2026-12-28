#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_logger::{Exporter, ExporterConfig, LogValue, LoggerLevel, LoggerService, Message, SamplingPolicy};

struct CaptureExporter {
  config: ExporterConfig,
  records: Mutex<Vec<Arc<Message>>>,
}

impl CaptureExporter {
  fn new(level: LoggerLevel) -> Arc<Self> {
    Arc::new(Self { config: ExporterConfig::new().with_default_level(level.as_u8()), records: Mutex::new(Vec::new()) })
  }

  fn snapshot(&self) -> Vec<Arc<Message>> {
    self.records.lock().unwrap().clone()
  }

  fn clear(&self) {
    self.records.lock().unwrap().clear();
  }
}

impl Exporter for CaptureExporter {
  fn config(&self) -> ExporterConfig {
    self.config.clone()
  }

  fn export(&self, msg: &Message) -> Result<(), String> {
    self.records.lock().unwrap().push(Arc::new(msg.clone()));
    Ok(())
  }

  fn export_shared(&self, msg: &Arc<Message>) -> Result<(), String> {
    self.records.lock().unwrap().push(Arc::clone(msg));
    Ok(())
  }
}

fn new_test_service(buffer_capacity: usize, level: LoggerLevel) -> (LoggerService, Arc<CaptureExporter>) {
  let svc = LoggerService::with_buffer_capacity(buffer_capacity);
  if let Some(id) = svc.console_exporter_id() {
    svc.remove_exporter(id);
  }
  svc.refresh_env_log_filter_from(|_| None);
  let cap = CaptureExporter::new(level);
  svc.register_exporter(cap.clone());
  (svc, cap)
}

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
  let policy = SamplingPolicy::new(60_000, 3, 5);
  svc.set_sampling_policy(Some(policy));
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
  svc.set_sampling_policy(Some(SamplingPolicy::new(60_000, 2, 0)));
  for _ in 0..20 {
    log.warn(vec!["invalid token".into()]);
  }
  assert_eq!(cap.snapshot().len(), 2);
  assert_eq!(svc.sampled_dropped_count(), 18);

  // initial == 0, thereafter == 0 drops everything.
  cap.clear();
  svc.set_sampling_policy(Some(SamplingPolicy::new(60_000, 0, 0)));
  for _ in 0..10 {
    log.warn(vec!["invalid token".into()]);
  }
  assert_eq!(cap.snapshot().len(), 0);
  assert_eq!(svc.sampled_dropped_count(), 28);

  // initial == 0, thereafter == 3 emits 3rd, 6th, 9th.
  cap.clear();
  svc.set_sampling_policy(Some(SamplingPolicy::new(60_000, 0, 3)));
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
fn tick_ms_zero_and_extreme_timestamps_handled_gracefully() {
  let (svc, cap) = new_test_service(0, LoggerLevel::Info);
  let log = svc.logger("svc:zero-tick");

  svc.set_sampling_policy(Some(SamplingPolicy::new(0, 1, 0)));
  for _ in 0..5 {
    log.info(vec!["tick-zero".into()]);
  }
  assert_eq!(cap.snapshot().len(), 5);
  assert_eq!(svc.sampled_dropped_count(), 0);

  cap.clear();
  svc.set_sampling_policy(Some(SamplingPolicy::new(0, 0, 0)));
  for _ in 0..5 {
    log.info(vec!["tick-zero".into()]);
  }
  assert_eq!(cap.snapshot().len(), 0);
  assert_eq!(svc.sampled_dropped_count(), 5);

  // Verify boundary timestamps (0 and u64::MAX) do not overflow or panic.
  svc.set_sampling_policy(Some(SamplingPolicy::new(1_000, 1, 0)));
  let msg = LogValue::from("edge");
  assert!(svc.check_sampling_at(2, "svc:edge", Some(&msg), 0));
  assert!(!svc.check_sampling_at(2, "svc:edge", Some(&msg), 0));
  assert!(svc.check_sampling_at(2, "svc:edge", Some(&msg), u64::MAX));
}

#[test]
fn distinct_targets_levels_and_message_keys_do_not_starve_each_other() {
  let (svc, cap) = new_test_service(0, LoggerLevel::Trace);
  svc.set_sampling_policy(Some(SamplingPolicy::new(60_000, 1, 0)));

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

  let svc = LoggerService::with_buffer_capacity(0);
  if let Some(id) = svc.console_exporter_id() {
    svc.remove_exporter(id);
  }
  svc.refresh_env_log_filter_from(|_| None);

  let default_cfg = ExporterConfig::default();
  let exp = Arc::new(BoundedQueueExporter { config: default_cfg.clone(), queued: Mutex::new(Vec::new()), queue_drops: AtomicUsize::new(0) });
  svc.register_exporter(exp.clone());
  svc.set_sampling_policy(Some(SamplingPolicy::new(60_000, 5, 100)));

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
  svc.set_sampling_policy(Some(SamplingPolicy::new(60_000, 1, 0)));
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
fn tick_window_rollover_deterministic() {
  let (svc, _) = new_test_service(0, LoggerLevel::Info);
  svc.set_sampling_policy(Some(SamplingPolicy::new(1_000, 2, 3)));
  let arg = LogValue::from("retrying");
  let lvl = LoggerLevel::Warn.as_u8();

  // First tick [10_000, 11_000): emit 1, 2, drop 3, 4, emit 5.
  let t0_results: Vec<bool> = (0..5).map(|_| svc.check_sampling_at(lvl, "net:pool", Some(&arg), 10_000)).collect();
  assert_eq!(t0_results, vec![true, true, false, false, true]);
  assert_eq!(svc.sampled_dropped_count(), 2);

  // Still inside first tick at 10_999ms: 6th record is dropped.
  assert!(!svc.check_sampling_at(lvl, "net:pool", Some(&arg), 10_999));
  assert_eq!(svc.sampled_dropped_count(), 3);

  // Exact tick rollover at 11_000ms: counter resets, fresh initial=2 burst emitted.
  let t1_results: Vec<bool> = (0..4).map(|_| svc.check_sampling_at(lvl, "net:pool", Some(&arg), 11_000)).collect();
  assert_eq!(t1_results, vec![true, true, false, false]);
  assert_eq!(svc.sampled_dropped_count(), 5);

  // Skipping ahead to 12_500ms: another fresh tick window.
  let t2_results: Vec<bool> = (0..3).map(|_| svc.check_sampling_at(lvl, "net:pool", Some(&arg), 12_500)).collect();
  assert_eq!(t2_results, vec![true, true, false]);
  assert_eq!(svc.sampled_dropped_count(), 6);

  // Clearing policy allows everything without incrementing dropped count.
  svc.set_sampling_policy(None);
  assert!(svc.check_sampling_at(lvl, "net:pool", Some(&arg), 12_500));
  assert_eq!(svc.sampled_dropped_count(), 6);
}

#[test]
fn lagging_timestamps_and_epoch_wraparound_do_not_rewind_window() {
  let (svc, _) = new_test_service(0, LoggerLevel::Info);
  svc.set_sampling_policy(Some(SamplingPolicy::new(1_000, 2, 0)));
  let arg = LogValue::from("skew");
  let lvl = LoggerLevel::Warn.as_u8();

  // Exhaust window 11 (11_000ms).
  assert!(svc.check_sampling_at(lvl, "net:skew", Some(&arg), 11_000));
  assert!(svc.check_sampling_at(lvl, "net:skew", Some(&arg), 11_000));
  assert!(!svc.check_sampling_at(lvl, "net:skew", Some(&arg), 11_000));

  // Delayed thread arriving with window 10 (10_500ms) must not rewind or re-trigger initial burst.
  assert!(!svc.check_sampling_at(lvl, "net:skew", Some(&arg), 10_500));
  assert!(!svc.check_sampling_at(lvl, "net:skew", Some(&arg), 11_500));

  // 32-bit window epoch wraparound: u32::MAX -> 0 must advance cleanly and reset the burst.
  let wrap_arg = LogValue::from("wrap");
  let last_epoch_ms = u64::from(u32::MAX) * 1_000;
  let wrapped_epoch_ms = (u64::from(u32::MAX) + 1) * 1_000;
  assert!(svc.check_sampling_at(lvl, "net:wrap", Some(&wrap_arg), last_epoch_ms));
  assert!(svc.check_sampling_at(lvl, "net:wrap", Some(&wrap_arg), last_epoch_ms));
  assert!(!svc.check_sampling_at(lvl, "net:wrap", Some(&wrap_arg), last_epoch_ms));

  assert!(svc.check_sampling_at(lvl, "net:wrap", Some(&wrap_arg), wrapped_epoch_ms));
  assert!(svc.check_sampling_at(lvl, "net:wrap", Some(&wrap_arg), wrapped_epoch_ms));
  assert!(!svc.check_sampling_at(lvl, "net:wrap", Some(&wrap_arg), wrapped_epoch_ms));
  // Lagging thread from pre-wrap epoch (u32::MAX) must not rewind post-wrap epoch (0).
  assert!(!svc.check_sampling_at(lvl, "net:wrap", Some(&wrap_arg), last_epoch_ms));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_tick_rollover_exact_per_window_totals() {
  use std::sync::Barrier;

  let (svc, _) = new_test_service(0, LoggerLevel::Info);
  let tick_ms = 1_000u64;
  let initial = 3u32;
  let thereafter = 5u32;
  svc.set_sampling_policy(Some(SamplingPolicy::new(tick_ms, initial, thereafter)));

  let threads = 8usize;
  let windows = 64usize;
  let per_thread_per_window = 20usize;
  let total_per_window = threads * per_thread_per_window;
  let expected_allowed_per_window = (initial as usize) + (total_per_window - initial as usize) / (thereafter as usize);

  let barrier = Arc::new(Barrier::new(threads));
  let per_window_allowed: Arc<Vec<AtomicUsize>> = Arc::new((0..windows).map(|_| AtomicUsize::new(0)).collect());
  let lvl = LoggerLevel::Error.as_u8();

  let handles: Vec<_> = (0..threads)
    .map(|_| {
      let (svc, barrier, allowed) = (svc.clone(), Arc::clone(&barrier), Arc::clone(&per_window_allowed));
      std::thread::spawn(move || {
        let arg = LogValue::from("rollover-storm");
        for w in 0..windows {
          let now_ms = ((w as u64) + 1) * tick_ms;
          barrier.wait();
          let mut local_allowed = 0usize;
          for _ in 0..per_thread_per_window {
            if svc.check_sampling_at(lvl, "concurrent:rollover", Some(&arg), now_ms) {
              local_allowed += 1;
            }
          }
          allowed[w].fetch_add(local_allowed, Ordering::Relaxed);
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
fn concurrent_sampling_and_runtime_policy_updates() {
  use std::sync::Barrier;

  let (svc, cap) = new_test_service(0, LoggerLevel::Info);
  svc.set_sampling_policy(Some(SamplingPolicy::new(60_000, 10, 5)));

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
    updater_svc.set_sampling_policy(Some(final_policy));
    final_policy
  });

  for w in workers {
    w.join().unwrap();
  }
  let final_policy = updater.join().unwrap();
  assert_eq!(svc.sampling_policy(), Some(final_policy));
}
