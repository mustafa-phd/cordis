#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

#[path = "../../../tests/common_temp_dir.rs"]
mod common_temp_dir;

use std::collections::HashSet;
use std::io;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};

use common_temp_dir::TempDir;
use cordis_logger::{BackpressureMode, Bindings, Exporter, ExporterConfig, FileExporter, FileExporterConfig, LogValue, LoggerLevel, LoggerType, Message, RotationPolicy};

fn make_msg(sn: u64, ts: u64, text: &str) -> Message {
  Message {
    sn,
    ts,
    name: Arc::from("reopen"),
    kind: LoggerType::Info,
    level: LoggerLevel::Info.as_u8(),
    args: vec![LogValue::from(text)],
    bindings: Bindings::default(),
    trace_id: None,
    span_id: None,
    parent_span_id: None,
    trace_flags: 0,
    span_name: None,
    tracestate: None,
  }
}

fn block_cfg() -> ExporterConfig {
  ExporterConfig::new().with_timestamps(false).with_backpressure(BackpressureMode::Block)
}

fn read_lines(path: &Path) -> Vec<String> {
  std::fs::read_to_string(path).unwrap().lines().map(str::to_owned).collect()
}

#[cfg(target_os = "linux")]
fn has_file_worker_thread() -> bool {
  std::fs::read_dir("/proc/self/task").unwrap().flatten().filter_map(|e| std::fs::read_to_string(e.path().join("comm")).ok()).any(|name| name.trim() == "cordis-file")
}

#[test]
fn reopen_after_external_rename_flushes_old_and_writes_new() {
  let dir = TempDir::new("file-reopen-rename");
  let active = dir.join("app.log");
  let rotated = dir.join("app.log.1");
  let exp = FileExporter::new(FileExporterConfig::new(&active).with_exporter_config(block_cfg()).with_rotation(RotationPolicy::Size(128)).with_max_files(Some(2))).unwrap();

  for i in 0..4u64 {
    exp.export(&make_msg(i + 1, 1_700_000_000_000 + i, &format!("before-{i}"))).unwrap();
  }
  std::fs::rename(&active, &rotated).unwrap();
  exp.reopen().unwrap();
  assert!(active.exists(), "reopen must recreate active log path");
  assert_eq!(exp.last_error(), None);

  for i in 0..4u64 {
    exp.export(&make_msg(10 + i, 1_700_000_000_100 + i, &format!("after-{i}"))).unwrap();
  }
  exp.flush();
  exp.shutdown();

  assert_eq!(read_lines(&rotated), (0..4).map(|i| format!("[I] reopen before-{i}")).collect::<Vec<_>>());
  assert_eq!(read_lines(&active), (0..4).map(|i| format!("[I] reopen after-{i}")).collect::<Vec<_>>());

  let entries: Vec<String> = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
  assert_eq!(entries.len(), 2, "external reopen must not create internal archive files: {entries:?}");
}

#[test]
fn reopen_resets_size_and_bucket_from_reopened_metadata() {
  let dir = TempDir::new("file-reopen-reset-meta");
  let active = dir.join("daily.log");
  let rotated = dir.join("daily.log.1");
  let exp = FileExporter::new(FileExporterConfig::new(&active).with_exporter_config(block_cfg()).with_rotation(RotationPolicy::DailyOrSize(90)).with_max_files(Some(2))).unwrap();

  // Write ~60 bytes in day 1 (below 90B size limit, sets bucket to day 1).
  exp.export(&make_msg(1, 86_400_000, "day1-line-aaaaaaaaaaaaaaaaaaaaaaaaaaaa")).unwrap();
  exp.flush();

  std::fs::rename(&active, &rotated).unwrap();
  exp.reopen().unwrap();

  // Write ~60 bytes in day 2: if size or bucket were NOT reset, either DailyOrSize would
  // internally archive daily.log on this first write to the freshly reopened file.
  exp.export(&make_msg(2, 86_400_000 * 2, "day2-line-bbbbbbbbbbbbbbbbbbbbbbbbbbbb")).unwrap();
  exp.flush();
  exp.shutdown();

  assert_eq!(read_lines(&rotated), vec!["[I] reopen day1-line-aaaaaaaaaaaaaaaaaaaaaaaaaaaa"]);
  assert_eq!(read_lines(&active), vec!["[I] reopen day2-line-bbbbbbbbbbbbbbbbbbbbbbbbbbbb"]);
  let entries: Vec<String> = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
  assert_eq!(entries.len(), 2, "reopen must reset size/bucket and avoid spurious internal rotation: {entries:?}");
}

#[test]
fn reopen_before_first_write_does_not_spawn_worker() {
  const CHILD_ENV: &str = "CORDIS_TEST_FILE_REOPEN_PRE_WRITE_CHILD";
  if std::env::var_os(CHILD_ENV).is_some() {
    #[cfg(target_os = "linux")]
    assert!(!has_file_worker_thread());

    let dir = TempDir::new("file-reopen-pre-write");
    let active = dir.join("pre.log");
    let rotated = dir.join("pre.log.1");
    let exp = FileExporter::new(FileExporterConfig::new(&active).with_exporter_config(block_cfg())).unwrap();

    #[cfg(target_os = "linux")]
    assert!(!has_file_worker_thread());

    std::fs::rename(&active, &rotated).unwrap();
    exp.reopen().unwrap();
    assert!(active.exists());
    assert_eq!(exp.last_error(), None);

    #[cfg(target_os = "linux")]
    assert!(!has_file_worker_thread(), "pre-first-write reopen must not spawn cordis-file worker");

    exp.export(&make_msg(1, 1_700_000_000_001, "after-pre-reopen")).unwrap();
    exp.flush();
    exp.shutdown();

    assert_eq!(std::fs::metadata(&rotated).unwrap().len(), 0);
    assert_eq!(read_lines(&active), vec!["[I] reopen after-pre-reopen"]);
    std::process::exit(0);
  }

  let exe = std::env::current_exe().unwrap();
  let status = Command::new(exe).args(["--exact", "reopen_before_first_write_does_not_spawn_worker", "--nocapture", "--test-threads=1"]).env(CHILD_ENV, "1").status().unwrap();
  assert!(status.success(), "child test failed: {status:?}");
}

#[cfg(unix)]
#[test]
fn reopen_rejects_symlink_and_records_last_error() {
  use std::os::unix::fs::symlink;

  let dir = TempDir::new("file-reopen-symlink");
  let active = dir.join("sym.log");
  let target = dir.join("outside.log");
  std::fs::write(&target, b"").unwrap();

  // 1. Pre-spawn symlink rejection
  let pre_exp = FileExporter::new(FileExporterConfig::new(&active).with_exporter_config(block_cfg())).unwrap();
  std::fs::remove_file(&active).unwrap();
  symlink(&target, &active).unwrap();
  let pre_err = pre_exp.reopen().unwrap_err();
  assert_eq!(pre_err.kind(), io::ErrorKind::InvalidInput);
  assert_eq!(pre_exp.last_error().as_deref(), Some(pre_err.to_string().as_str()));
  pre_exp.shutdown();

  // 2. Post-spawn symlink rejection + recovery after symlink removal
  std::fs::remove_file(&active).unwrap();
  let exp = FileExporter::new(FileExporterConfig::new(&active).with_exporter_config(block_cfg())).unwrap();
  exp.export(&make_msg(1, 1_700_000_000_001, "before-sym")).unwrap();
  exp.flush();

  let rotated = dir.join("sym.log.1");
  std::fs::rename(&active, &rotated).unwrap();
  symlink(&target, &active).unwrap();

  let err = exp.reopen().unwrap_err();
  assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
  assert_eq!(exp.last_error().as_deref(), Some(err.to_string().as_str()));

  // Replacing the symlink with a clean path allows subsequent reopen + writes to recover.
  std::fs::remove_file(&active).unwrap();
  exp.reopen().unwrap();
  exp.export(&make_msg(2, 1_700_000_000_002, "recovered")).unwrap();
  exp.flush();
  exp.shutdown();

  assert_eq!(read_lines(&rotated), vec!["[I] reopen before-sym"]);
  assert_eq!(read_lines(&active), vec!["[I] reopen recovered"]);
  assert_eq!(std::fs::metadata(&target).unwrap().len(), 0);
}

#[test]
fn reopen_after_shutdown_returns_error_without_hanging() {
  let dir = TempDir::new("file-reopen-shutdown");

  // 1. Pre-spawn shutdown
  let pre_exp = FileExporter::new(FileExporterConfig::new(dir.join("pre-shut.log")).with_exporter_config(block_cfg())).unwrap();
  pre_exp.shutdown();
  let err = pre_exp.reopen().unwrap_err();
  assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
  assert_eq!(pre_exp.last_error().as_deref(), Some(err.to_string().as_str()));

  // 2. Post-spawn shutdown
  let post_path = dir.join("post-shut.log");
  let post_exp = FileExporter::new(FileExporterConfig::new(&post_path).with_exporter_config(block_cfg())).unwrap();
  post_exp.export(&make_msg(1, 1_700_000_000_001, "written")).unwrap();
  post_exp.shutdown();
  let err = post_exp.reopen().unwrap_err();
  assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
  assert_eq!(post_exp.last_error().as_deref(), Some(err.to_string().as_str()));
  assert_eq!(read_lines(&post_path), vec!["[I] reopen written"]);
}

#[test]
fn concurrent_logging_during_reopen_loses_zero_records_under_block_mode() {
  let dir = TempDir::new("file-reopen-concurrent");
  let active = dir.join("concurrent.log");
  let exp = Arc::new(FileExporter::new(FileExporterConfig::new(&active).with_exporter_config(block_cfg().with_queue_capacity(64))).unwrap());

  const WRITERS: usize = 4;
  const PER_WRITER: usize = 500;
  let barrier = Arc::new(Barrier::new(WRITERS + 1));
  let writers_done = Arc::new(AtomicBool::new(false));
  let mut rotated_paths = Vec::new();

  std::thread::scope(|s| {
    let mut handles = Vec::with_capacity(WRITERS);
    for t in 0..WRITERS {
      let (exp, b) = (Arc::clone(&exp), Arc::clone(&barrier));
      handles.push(s.spawn(move || {
        b.wait();
        for i in 0..PER_WRITER {
          let sn = (t * PER_WRITER + i + 1) as u64;
          exp.export(&make_msg(sn, 1_700_000_000_000 + sn, &format!("rec-{t}-{i:04}"))).unwrap();
        }
      }));
    }

    let rotator = {
      let (exp, b, done, active, dir_path) = (Arc::clone(&exp), Arc::clone(&barrier), Arc::clone(&writers_done), active.clone(), dir.path().to_path_buf());
      s.spawn(move || {
        let mut paths = Vec::new();
        b.wait();
        let mut seq = 0usize;
        while !done.load(Ordering::Acquire) || seq < 4 {
          let rot = dir_path.join(format!("concurrent.log.{seq}"));
          if std::fs::rename(&active, &rot).is_ok() {
            exp.reopen().unwrap();
            paths.push(rot);
            seq += 1;
          } else {
            std::thread::yield_now();
          }
          if seq >= 12 {
            break;
          }
        }
        paths
      })
    };

    for h in handles {
      h.join().unwrap();
    }
    writers_done.store(true, Ordering::Release);
    rotated_paths = rotator.join().unwrap();
  });

  exp.flush();
  exp.shutdown();

  assert_eq!(exp.dropped_count(), 0);
  assert_eq!(exp.last_error(), None);
  assert!(!rotated_paths.is_empty(), "expected at least one rotation during concurrent logging");

  let mut seen = HashSet::new();
  for path in rotated_paths.iter().chain(std::iter::once(&active)) {
    for line in read_lines(path) {
      assert!(seen.insert(line.clone()), "duplicate log line observed: {line}");
    }
  }
  assert_eq!(seen.len(), WRITERS * PER_WRITER, "lost records during concurrent reopen");
  for t in 0..WRITERS {
    for i in 0..PER_WRITER {
      let expected = format!("[I] reopen rec-{t}-{i:04}");
      assert!(seen.contains(&expected), "missing record: {expected}");
    }
  }
}
