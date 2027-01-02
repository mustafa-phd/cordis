use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

use cordis_logger::{BackpressureMode, Exporter, ExporterConfig, FileExporter, FileExporterConfig, LogValue, LoggerService, LoggerType, WriterExporter};

use crate::common::{GatedWriter, SharedBuf, WriteGate, block_cfg, make_msg, strip_console};
use crate::common_temp_dir::TempDir;

#[test]
fn shared_queue_lossy_concurrent_16_plus_producers_small_capacity_without_flush() {
  const THREADS: usize = 20;
  const QUEUE_CAP: usize = 8;
  const PER_THREAD: usize = 32;

  let buf = SharedBuf::default();
  let cfg = ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Lossy).with_queue_capacity(QUEUE_CAP).with_queue_max_bytes(64 * 1024);
  let exp = Arc::new(WriterExporter::with_config(buf.clone(), cfg));

  let barrier = Arc::new(Barrier::new(THREADS));
  let ok_count = Arc::new(AtomicUsize::new(0));
  let err_count = Arc::new(AtomicUsize::new(0));

  std::thread::scope(|s| {
    for t in 0..THREADS {
      let (exp, barrier, ok_count, err_count) = (Arc::clone(&exp), Arc::clone(&barrier), Arc::clone(&ok_count), Arc::clone(&err_count));
      s.spawn(move || {
        barrier.wait();
        for i in 0..PER_THREAD {
          let sn = (t * PER_THREAD + i + 1) as u64;
          match exp.export(&make_msg(sn, 1_700_000_000_000 + sn, "lossy", LoggerType::Info, "payload")) {
            Ok(()) => {
              ok_count.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
              assert!(e.contains("queue full"), "unexpected lossy error: {e}");
              err_count.fetch_add(1, Ordering::Relaxed);
            }
          }
        }
      });
    }
  });

  exp.flush();
  exp.shutdown();

  let ok = ok_count.load(Ordering::Acquire);
  let err = err_count.load(Ordering::Acquire);
  assert_eq!(ok + err, THREADS * PER_THREAD);
  assert!(ok > 0, "at least some records must be accepted");
  assert_eq!(exp.dropped_count() as usize, err);
  assert_eq!(buf.line_count(), ok);
}

#[test]
fn shared_queue_block_mode_release_budget_wakeups_16_plus_producers() {
  const THREADS: usize = 20;
  const QUEUE_CAP: usize = 4;
  const PER_THREAD: usize = 25;

  let buf = SharedBuf::default();
  let cfg = ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Block).with_queue_capacity(QUEUE_CAP).with_queue_max_bytes(16 * 1024);
  let exp = Arc::new(WriterExporter::with_config(buf.clone(), cfg));

  let barrier = Arc::new(Barrier::new(THREADS));
  std::thread::scope(|s| {
    for t in 0..THREADS {
      let (exp, barrier) = (Arc::clone(&exp), Arc::clone(&barrier));
      s.spawn(move || {
        barrier.wait();
        for i in 0..PER_THREAD {
          let sn = (t * PER_THREAD + i + 1) as u64;
          exp.export(&make_msg(sn, 1_700_000_000_000 + sn, "blk", LoggerType::Info, "record")).expect("block mode must never drop");
        }
      });
    }
  });

  exp.flush();
  exp.shutdown();

  assert_eq!(exp.dropped_count(), 0);
  assert_eq!(exp.last_error(), None);
  assert_eq!(buf.line_count(), THREADS * PER_THREAD);
}

#[test]
fn shared_queue_block_mode_shutdown_wakes_all_blocked_producers() {
  const THREADS: usize = 20;
  const QUEUE_CAP: usize = 2;
  const PER_THREAD: usize = 16;

  let gate = WriteGate::new();
  let cfg = ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Block).with_queue_capacity(QUEUE_CAP).with_queue_max_bytes(4 * 1024);
  let exp = Arc::new(WriterExporter::with_config(GatedWriter::new(Arc::clone(&gate), SharedBuf::default(), false), cfg));

  let start_barrier = Arc::new(Barrier::new(THREADS + 1));
  let disconnected = Arc::new(AtomicUsize::new(0));

  std::thread::scope(|s| {
    for t in 0..THREADS {
      let (exp, start_barrier, disconnected) = (Arc::clone(&exp), Arc::clone(&start_barrier), Arc::clone(&disconnected));
      s.spawn(move || {
        start_barrier.wait();
        for i in 0..PER_THREAD {
          let sn = (t * PER_THREAD + i + 1) as u64;
          match exp.export(&make_msg(sn, 1_700_000_000_000 + sn, "shut", LoggerType::Info, "payload")) {
            Ok(()) => {}
            Err(e) => {
              assert!(e.contains("disconnected"), "expected disconnected error on shutdown, got: {e}");
              disconnected.fetch_add(1, Ordering::Relaxed);
              break;
            }
          }
        }
      });
    }

    start_barrier.wait();

    // Wait until the worker enters GatedWriter::write so the tiny queue fills and producers park on not_full.
    gate.wait_entered();

    // Trigger shutdown on a helper thread (sets closed + notifies not_full), then unblock the writer so the worker exits cleanly.
    let shut_exp = Arc::clone(&exp);
    let shut_barrier = Arc::new(Barrier::new(2));
    let sb = Arc::clone(&shut_barrier);
    s.spawn(move || {
      sb.wait();
      shut_exp.shutdown();
    });
    shut_barrier.wait();
    gate.release();
  });

  // Every producer thread joined cleanly without deadlocking, and shutdown completed.
  assert_eq!(exp.dropped_count(), 0);
  // Post-shutdown export must immediately fail as disconnected.
  let err = exp.export(&make_msg(999, 1_700_000_000_999, "after", LoggerType::Info, "x")).unwrap_err();
  assert!(err.contains("disconnected"), "unexpected post-shutdown error: {err}");
  let _ = disconnected.load(Ordering::Acquire);
}

#[test]
fn shared_queue_lossy_skewed_producers_do_not_drop_below_capacity() {
  const QUEUE_CAP: usize = 64;
  const QUEUE_MAX_BYTES: usize = 1024 * 1024;
  const IDLE_THREADS: usize = 15;
  const BUSY_RECORDS: usize = 40;

  let gate = WriteGate::new();
  let out = SharedBuf::default();
  let cfg = ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Lossy).with_queue_capacity(QUEUE_CAP).with_queue_max_bytes(QUEUE_MAX_BYTES);
  let exp = Arc::new(WriterExporter::with_config(GatedWriter::new(Arc::clone(&gate), out.clone(), false), cfg));

  // Exceed BufWriter's 64 KiB buffer with one record so the worker deterministically pauses inside GatedWriter::write.
  let trigger_payload = "t".repeat(65 * 1024);
  exp.export(&make_msg(1, 1_700_000_000_001, "skew", LoggerType::Info, &trigger_payload)).expect("trigger record must succeed");
  gate.wait_entered();

  // Spread budget across 15 other threads/shards: each pulls a batch of 4 items (60 items total) and uses only 1,
  // leaving 45 unused items stranded in those idle shards while global_avail drops to <= 3 items.
  std::thread::scope(|s| {
    for i in 0..IDLE_THREADS {
      let exp = Arc::clone(&exp);
      s.spawn(move || {
        let sn = (i + 2) as u64;
        exp.export(&make_msg(sn, 1_700_000_000_000 + sn, "idle", LoggerType::Info, "small")).expect("idle shard record must succeed");
      });
    }
  });

  // A single busy producer thread now enqueues 40 small records. Total in-flight is 1 + 15 + 40 = 56 < 64 (QUEUE_CAP),
  // so Lossy mode must reclaim unused per-shard budget and drop zero records.
  std::thread::scope(|s| {
    let exp = Arc::clone(&exp);
    s.spawn(move || {
      for i in 0..BUSY_RECORDS {
        let sn = (IDLE_THREADS + i + 2) as u64;
        exp.export(&make_msg(sn, 1_700_000_000_000 + sn, "busy", LoggerType::Info, "small")).expect("busy producer must not drop below configured capacity");
      }
    });
  });

  gate.release();
  exp.flush();
  exp.shutdown();

  assert_eq!(exp.dropped_count(), 0);
  assert_eq!(exp.last_error(), None);
  assert_eq!(out.line_count(), 1 + IDLE_THREADS + BUSY_RECORDS);
}

#[test]
fn shared_queue_lossy_large_record_succeeds_after_budget_fragmented_across_shards() {
  // batch_items = 32 / 16 = 2, batch_bytes = 1088 KiB / 16 = 68 KiB.
  const QUEUE_CAP: usize = 32;
  const QUEUE_MAX_BYTES: usize = 1088 * 1024;
  const IDLE_THREADS: usize = 14;

  let gate = WriteGate::new();
  let out = SharedBuf::default();
  let cfg = ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Lossy).with_queue_capacity(QUEUE_CAP).with_queue_max_bytes(QUEUE_MAX_BYTES);
  let exp = Arc::new(WriterExporter::with_config(GatedWriter::new(Arc::clone(&gate), out.clone(), false), cfg));

  // Pause the worker inside GatedWriter::write with one 65 KiB record (consumes 1 batch of 2 items / 68 KiB).
  let trigger_payload = "p".repeat(65 * 1024);
  exp.export(&make_msg(1, 1_700_000_000_001, "pause", LoggerType::Info, &trigger_payload)).expect("trigger record must succeed");
  gate.wait_entered();

  // 14 idle threads each pull (2 items, 68 KiB) and use only (1 item, ~30 B), stranding 14 items and ~952 KiB.
  std::thread::scope(|s| {
    for i in 0..IDLE_THREADS {
      let exp = Arc::clone(&exp);
      s.spawn(move || {
        let sn = (i + 2) as u64;
        exp.export(&make_msg(sn, 1_700_000_000_000 + sn, "frag", LoggerType::Info, "tiny")).expect("idle fragment record must succeed");
      });
    }
  });

  // Final producer thread pulls the last (2 items, 68 KiB) from global_avail, uses both items so its own shard has
  // 0 items AND global_avail is (0, 0), then submits a 128 KiB record (> batch_bytes = 68 KiB, well within ~1 MiB free).
  let large_payload = "L".repeat(128 * 1024);
  std::thread::scope(|s| {
    let exp = Arc::clone(&exp);
    let large_payload = large_payload.as_str();
    s.spawn(move || {
      exp.export(&make_msg(100, 1_700_000_000_100, "large", LoggerType::Info, "warmup1")).expect("warmup 1 must succeed");
      exp.export(&make_msg(101, 1_700_000_000_101, "large", LoggerType::Info, "warmup2")).expect("warmup 2 must succeed");
      exp.export(&make_msg(102, 1_700_000_000_102, "large", LoggerType::Info, large_payload)).expect("valid large record within total capacity must succeed after reclaiming across shards");
    });
  });

  gate.release();
  exp.flush();
  exp.shutdown();

  assert_eq!(exp.dropped_count(), 0);
  assert_eq!(exp.last_error(), None);
  assert_eq!(out.line_count(), 1 + IDLE_THREADS + 3);
}

#[test]
fn update_queue_limits_concurrent_with_first_export_never_disconnects() {
  const ROUNDS: usize = 64;
  const UPDATERS: usize = 4;

  let oversized = "x".repeat(512);
  for round in 0..ROUNDS {
    let out = SharedBuf::default();
    let cfg = ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Block).with_queue_capacity(64).with_queue_max_bytes(64 * 1024);
    let exp = Arc::new(WriterExporter::with_config(out.clone(), cfg));
    let barrier = Arc::new(Barrier::new(UPDATERS + 1));

    std::thread::scope(|s| {
      for _ in 0..UPDATERS {
        let (exp, barrier) = (Arc::clone(&exp), Arc::clone(&barrier));
        s.spawn(move || {
          barrier.wait();
          for _ in 0..4 {
            exp.update_queue_limits(4, 128).unwrap_or_else(|err| panic!("round {round}: spurious update_queue_limits failure during lazy init: {err}"));
          }
        });
      }

      barrier.wait();
      exp.export(&make_msg(1, 1_700_000_000_001, "init", LoggerType::Info, "first")).unwrap_or_else(|err| panic!("round {round}: first export failed: {err}"));
    });

    exp.flush();
    assert_eq!(exp.dropped_count(), 0, "round {round}: small first record must not be dropped");
    assert_eq!(out.line_count(), 1, "round {round}: first record must be written");

    let err = exp.export(&make_msg(2, 1_700_000_000_002, "init", LoggerType::Info, &oversized)).expect_err("updated 128-byte limit must reject 512-byte record");
    assert!(err.contains("queue full"), "round {round}: expected queue full error, got: {err}");
    assert_eq!(exp.dropped_count(), 1, "round {round}: oversized record must increment dropped_count");

    exp.update_queue_limits(16, 64 * 1024).unwrap();
    exp.export(&make_msg(3, 1_700_000_000_003, "init", LoggerType::Info, &oversized)).expect("512-byte record must succeed after growing queue_max_bytes");
    exp.flush();
    exp.shutdown();

    assert_eq!(out.line_count(), 2, "round {round}: expected first + grown record");
    assert_eq!(exp.dropped_count(), 1, "round {round}: only the single oversized record should be dropped");
  }
}

#[test]
fn update_queue_limits_concurrent_with_first_file_log_via_service_reload() {
  const ROUNDS: usize = 32;

  let dir = TempDir::new("queue-limits-init-race");
  let oversized = "y".repeat(512);
  for round in 0..ROUNDS {
    let path = dir.join(format!("race-{round}.log"));
    let exp = Arc::new(FileExporter::new(FileExporterConfig::new(&path).with_exporter_config(block_cfg().with_queue_capacity(64).with_queue_max_bytes(64 * 1024))).unwrap());
    let svc = LoggerService::with_buffer_capacity(0);
    strip_console(&svc);
    let id = svc.register_exporter(exp.clone());

    let barrier = Arc::new(Barrier::new(3));
    std::thread::scope(|s| {
      for r in 0..2 {
        let (svc, barrier) = (svc.clone(), Arc::clone(&barrier));
        s.spawn(move || {
          barrier.wait();
          let res = svc.modify_exporter_config(id, |cfg| {
            cfg.queue_capacity = 4 + r;
            cfg.queue_max_bytes = 128;
          });
          assert_eq!(res, Ok(true), "round {round}: reloader {r} hit spurious error during lazy worker init");
        });
      }

      let log = svc.logger("file:init-race");
      barrier.wait();
      log.info(vec![LogValue::from("first")]);
    });

    exp.flush();
    assert_eq!(svc.exporter_config(id).unwrap().queue_max_bytes, 128);
    assert_eq!(exp.dropped_count(), 0, "round {round}: first small record must not be dropped");

    svc.logger("file:init-race").info(vec![LogValue::from(oversized.as_str())]);
    exp.flush();
    assert_eq!(exp.dropped_count(), 1, "round {round}: updated 128-byte limit must reject 512-byte record");
    exp.shutdown();
  }
}

#[test]
fn update_queue_limits_after_shutdown_returns_disconnected() {
  let pre_exp = WriterExporter::with_config(SharedBuf::default(), ExporterConfig::new().with_queue_capacity(16).with_queue_max_bytes(4096));
  pre_exp.shutdown();
  assert_eq!(pre_exp.update_queue_limits(8, 1024), Err("exporter worker disconnected"));

  let post_exp = WriterExporter::with_config(SharedBuf::default(), ExporterConfig::new().with_queue_capacity(16).with_queue_max_bytes(4096));
  post_exp.export(&make_msg(1, 1_700_000_000_001, "shut", LoggerType::Info, "spawn")).unwrap();
  post_exp.shutdown();
  assert_eq!(post_exp.update_queue_limits(8, 1024), Err("exporter worker disconnected"));
}

#[test]
fn shared_queue_shrink_records_debt_before_reclaim_and_retires_cached_shard_tokens() {
  const INITIAL_CAP: usize = 64;
  const INITIAL_MAX_BYTES: usize = 1024 * 1024;
  const SHRUNK_CAP: usize = 2;
  const SHRUNK_MAX_BYTES: usize = 512;
  const IDLE_THREADS: usize = 12;

  let gate = WriteGate::new();
  let out = SharedBuf::default();
  let cfg = ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Lossy).with_queue_capacity(INITIAL_CAP).with_queue_max_bytes(INITIAL_MAX_BYTES);
  let exp = Arc::new(WriterExporter::with_config(GatedWriter::new(Arc::clone(&gate), out.clone(), false), cfg));

  // Pause the worker with a >64 KiB record so subsequent shard budgets stay cached while in flight.
  let trigger = "t".repeat(65 * 1024);
  exp.export(&make_msg(1, 1_700_000_000_001, "shrink", LoggerType::Info, &trigger)).expect("trigger record must succeed");
  gate.wait_entered();

  // Populate cached per-shard tokens across 12 threads (each pulls batch_items=4, uses 1, strands 3).
  std::thread::scope(|s| {
    for i in 0..IDLE_THREADS {
      let exp = Arc::clone(&exp);
      s.spawn(move || {
        let sn = (i + 2) as u64;
        exp.export(&make_msg(sn, 1_700_000_000_000 + sn, "shard", LoggerType::Info, "ok")).expect("initial shard record must succeed");
      });
    }
  });

  // Shrink queue limits well below the 13 in-flight records: debt must be recorded before reclaiming
  // shard budgets, and reclaim_to_global must retire debt before returning cached tokens to global_avail.
  exp.update_queue_limits(SHRUNK_CAP, SHRUNK_MAX_BYTES).expect("shrink resize must succeed");

  // Because 13 records are still in flight (exceeding shrunk cap=2 and bytes=512), a new record
  // must immediately hit queue full rather than borrowing stale cached shard tokens.
  let err = exp.export(&make_msg(99, 1_700_000_000_099, "shrink", LoggerType::Info, "after-shrink")).expect_err("shrunk queue with in-flight debt must reject new lossy records");
  assert!(err.contains("queue full"), "expected queue full error after shrink, got: {err}");
  assert_eq!(exp.dropped_count(), 1);

  // Release the worker and flush so all in-flight records pay down the shrink debt cleanly.
  gate.release();
  exp.flush();
  assert_eq!(out.line_count(), 1 + IDLE_THREADS);

  // Once debt is paid down, shrunk limits are active: small records fit, oversized records are dropped.
  exp.export(&make_msg(100, 1_700_000_000_100, "shrink", LoggerType::Info, "fits")).expect("small record must succeed once shrink debt is retired");
  let oversized = "x".repeat(SHRUNK_MAX_BYTES + 64);
  let err2 = exp.export(&make_msg(101, 1_700_000_000_101, "shrink", LoggerType::Info, &oversized)).expect_err("oversized record must be rejected under shrunk max_bytes");
  assert!(err2.contains("queue full"), "expected queue full for oversized record, got: {err2}");
  assert_eq!(exp.dropped_count(), 2);

  exp.flush();
  exp.shutdown();
  assert_eq!(out.line_count(), 1 + IDLE_THREADS + 1);
}
