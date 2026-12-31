use std::io::{self, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Condvar, Mutex};

use cordis_logger::{BackpressureMode, Exporter, ExporterConfig, LoggerType, WriterExporter};

use crate::common::make_msg;

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);
impl SharedBuf {
  fn line_count(&self) -> usize {
    String::from_utf8(self.0.lock().unwrap().clone()).unwrap().lines().count()
  }
}
impl Write for SharedBuf {
  fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
    self.0.lock().unwrap().extend_from_slice(buf);
    Ok(buf.len())
  }
  fn flush(&mut self) -> io::Result<()> {
    Ok(())
  }
}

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

  struct Gate {
    state: Mutex<(bool, bool)>,
    cv: Condvar,
  }
  struct GatedWriter {
    gate: Arc<Gate>,
    buf: Vec<u8>,
  }
  impl Write for GatedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
      let mut st = self.gate.state.lock().unwrap();
      if !st.0 {
        st.0 = true;
        self.gate.cv.notify_all();
      }
      while !st.1 {
        st = self.gate.cv.wait(st).unwrap();
      }
      self.buf.extend_from_slice(data);
      Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
      Ok(())
    }
  }

  let gate = Arc::new(Gate { state: Mutex::new((false, false)), cv: Condvar::new() });
  let cfg = ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Block).with_queue_capacity(QUEUE_CAP).with_queue_max_bytes(4 * 1024);
  let exp = Arc::new(WriterExporter::with_config(GatedWriter { gate: Arc::clone(&gate), buf: Vec::new() }, cfg));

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
    {
      let mut st = gate.state.lock().unwrap();
      while !st.0 {
        st = gate.cv.wait(st).unwrap();
      }
    }

    // Trigger shutdown on a helper thread (sets closed + notifies not_full), then unblock the writer so the worker exits cleanly.
    let shut_exp = Arc::clone(&exp);
    let shut_barrier = Arc::new(Barrier::new(2));
    let sb = Arc::clone(&shut_barrier);
    s.spawn(move || {
      sb.wait();
      shut_exp.shutdown();
    });
    shut_barrier.wait();
    {
      let mut st = gate.state.lock().unwrap();
      st.1 = true;
      gate.cv.notify_all();
    }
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

  struct Gate {
    state: Mutex<(bool, bool)>,
    cv: Condvar,
  }
  struct GatedWriter {
    gate: Arc<Gate>,
    out: SharedBuf,
  }
  impl Write for GatedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
      let mut st = self.gate.state.lock().unwrap();
      if !st.0 {
        st.0 = true;
        self.gate.cv.notify_all();
      }
      while !st.1 {
        st = self.gate.cv.wait(st).unwrap();
      }
      self.out.write(data)
    }
    fn flush(&mut self) -> io::Result<()> {
      Ok(())
    }
  }

  let gate = Arc::new(Gate { state: Mutex::new((false, false)), cv: Condvar::new() });
  let out = SharedBuf::default();
  let cfg = ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Lossy).with_queue_capacity(QUEUE_CAP).with_queue_max_bytes(QUEUE_MAX_BYTES);
  let exp = Arc::new(WriterExporter::with_config(GatedWriter { gate: Arc::clone(&gate), out: out.clone() }, cfg));

  // Exceed BufWriter's 64 KiB buffer with one record so the worker deterministically pauses inside GatedWriter::write.
  let trigger_payload = "t".repeat(65 * 1024);
  exp.export(&make_msg(1, 1_700_000_000_001, "skew", LoggerType::Info, &trigger_payload)).expect("trigger record must succeed");
  {
    let mut st = gate.state.lock().unwrap();
    while !st.0 {
      st = gate.cv.wait(st).unwrap();
    }
  }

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

  {
    let mut st = gate.state.lock().unwrap();
    st.1 = true;
    gate.cv.notify_all();
  }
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

  struct Gate {
    state: Mutex<(bool, bool)>,
    cv: Condvar,
  }
  struct GatedWriter {
    gate: Arc<Gate>,
    out: SharedBuf,
  }
  impl Write for GatedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
      let mut st = self.gate.state.lock().unwrap();
      if !st.0 {
        st.0 = true;
        self.gate.cv.notify_all();
      }
      while !st.1 {
        st = self.gate.cv.wait(st).unwrap();
      }
      self.out.write(data)
    }
    fn flush(&mut self) -> io::Result<()> {
      Ok(())
    }
  }

  let gate = Arc::new(Gate { state: Mutex::new((false, false)), cv: Condvar::new() });
  let out = SharedBuf::default();
  let cfg = ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Lossy).with_queue_capacity(QUEUE_CAP).with_queue_max_bytes(QUEUE_MAX_BYTES);
  let exp = Arc::new(WriterExporter::with_config(GatedWriter { gate: Arc::clone(&gate), out: out.clone() }, cfg));

  // Pause the worker inside GatedWriter::write with one 65 KiB record (consumes 1 batch of 2 items / 68 KiB).
  let trigger_payload = "p".repeat(65 * 1024);
  exp.export(&make_msg(1, 1_700_000_000_001, "pause", LoggerType::Info, &trigger_payload)).expect("trigger record must succeed");
  {
    let mut st = gate.state.lock().unwrap();
    while !st.0 {
      st = gate.cv.wait(st).unwrap();
    }
  }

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

  {
    let mut st = gate.state.lock().unwrap();
    st.1 = true;
    gate.cv.notify_all();
  }
  exp.flush();
  exp.shutdown();

  assert_eq!(exp.dropped_count(), 0);
  assert_eq!(exp.last_error(), None);
  assert_eq!(out.line_count(), 1 + IDLE_THREADS + 3);
}
