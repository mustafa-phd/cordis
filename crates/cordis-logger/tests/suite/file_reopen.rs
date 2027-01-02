use std::collections::HashSet;
use std::io;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};

use cordis_logger::{Exporter, FileExporter, FileExporterConfig, LoggerType, Message, RotationPolicy};

#[cfg(target_os = "linux")]
use crate::common::has_worker_thread;
use crate::common::{block_cfg, make_msg as make_msg_full, read_lines};
use crate::common_temp_dir::TempDir;

fn make_msg(sn: u64, ts: u64, text: &str) -> Message {
  make_msg_full(sn, ts, "reopen", LoggerType::Info, text)
}

#[cfg(target_os = "linux")]
fn has_file_worker_thread() -> bool {
  has_worker_thread(|name| name == "cordis-file")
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
  let status = Command::new(exe).args(["--exact", "file_reopen::reopen_before_first_write_does_not_spawn_worker", "--nocapture", "--test-threads=1"]).env(CHILD_ENV, "1").status().unwrap();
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

  // 1. Pre-spawn symlink rejection + recovery clears last_error immediately on reopen
  let pre_exp = FileExporter::new(FileExporterConfig::new(&active).with_exporter_config(block_cfg())).unwrap();
  std::fs::remove_file(&active).unwrap();
  symlink(&target, &active).unwrap();
  let pre_err = pre_exp.reopen().unwrap_err();
  assert_eq!(pre_err.kind(), io::ErrorKind::InvalidInput);
  assert_eq!(pre_exp.last_error().as_deref(), Some(pre_err.to_string().as_str()));
  std::fs::remove_file(&active).unwrap();
  pre_exp.reopen().unwrap();
  assert_eq!(pre_exp.last_error(), None, "successful pre-spawn reopen must clear stale last_error");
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

  // Replacing the symlink with a clean path allows subsequent reopen + writes to recover,
  // and reopen itself clears last_error before any subsequent write.
  std::fs::remove_file(&active).unwrap();
  exp.reopen().unwrap();
  assert_eq!(exp.last_error(), None, "successful post-spawn reopen must clear stale last_error");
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

#[cfg(unix)]
#[test]
fn startup_unlinks_active_file_sharing_inode_with_archive() {
  use std::os::unix::fs::MetadataExt as _;

  let dir = TempDir::new("file-startup-shared-inode");
  let active = dir.join("app.log");
  let archive = dir.join("app.log.2023-11-14.000001");
  std::fs::write(&active, "[I] reopen archived-before-crash\n").unwrap();
  std::fs::hard_link(&active, &archive).unwrap();
  assert_eq!(std::fs::metadata(&active).unwrap().ino(), std::fs::metadata(&archive).unwrap().ino());

  let exp = FileExporter::new(FileExporterConfig::new(&active).with_exporter_config(block_cfg()).with_rotation(RotationPolicy::Size(128))).unwrap();
  let active_meta = std::fs::metadata(&active).unwrap();
  let archive_meta = std::fs::metadata(&archive).unwrap();
  assert_ne!(active_meta.ino(), archive_meta.ino(), "startup must unlink shared-inode active file and open a distinct inode");
  assert_eq!(active_meta.len(), 0);
  assert_eq!(read_lines(&archive), vec!["[I] reopen archived-before-crash"]);

  exp.export(&make_msg(1, 1_700_000_000_001, "after-shared-inode-recovery")).unwrap();
  exp.flush();
  exp.shutdown();

  assert_eq!(read_lines(&archive), vec!["[I] reopen archived-before-crash"]);
  assert_eq!(read_lines(&active), vec!["[I] reopen after-shared-inode-recovery"]);
}

#[cfg(unix)]
#[test]
#[ignore = "worker invoked by file_exporter_sigkill_mid_rotation_recovers_cleanly"]
fn file_exporter_sigkill_rotation_worker() {
  use std::io::Write as _;

  let Ok(path) = std::env::var("CORDIS_LOGGER_SIGKILL_PATH") else { return };
  let start: u64 = std::env::var("CORDIS_LOGGER_SIGKILL_START").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
  let max_count: u64 = std::env::var("CORDIS_LOGGER_SIGKILL_MAX").ok().and_then(|s| s.parse().ok()).unwrap_or(2_000);

  let exp = FileExporter::new(FileExporterConfig::new(&path).with_exporter_config(block_cfg()).with_rotation(RotationPolicy::Size(64)).with_max_files(Some(32))).unwrap();
  let mut stdout = io::stdout().lock();
  for i in start..max_count {
    exp.export(&make_msg(i + 1, 1_700_000_000_000 + i, &format!("rot-{i:05}-payload-padding"))).unwrap();
    exp.flush();
    writeln!(stdout, "PROGRESS:{}", i + 1).unwrap();
    stdout.flush().unwrap();
  }
  exp.shutdown();
}

#[cfg(unix)]
#[test]
fn file_exporter_sigkill_mid_rotation_recovers_cleanly() {
  use std::io::{BufRead as _, BufReader};
  use std::os::unix::fs::MetadataExt as _;
  use std::os::unix::process::ExitStatusExt as _;
  use std::process::Stdio;

  let dir = TempDir::new("file-sigkill-rotation");
  let active = dir.join("rot.log");
  let exe = std::env::current_exe().unwrap();

  let mut start = 0u64;
  for round in 0..2u64 {
    let kill_after = start + 12;
    let mut child = Command::new(&exe)
      .args(["--exact", "file_reopen::file_exporter_sigkill_rotation_worker", "--ignored", "--nocapture"])
      .env("CORDIS_LOGGER_SIGKILL_PATH", &active)
      .env("CORDIS_LOGGER_SIGKILL_START", start.to_string())
      .env("CORDIS_LOGGER_SIGKILL_MAX", (start + 4_000).to_string())
      .stdin(Stdio::null())
      .stdout(Stdio::piped())
      .stderr(Stdio::inherit())
      .spawn()
      .unwrap();

    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    let mut last_reported = start;
    loop {
      line.clear();
      let n = reader.read_line(&mut line).unwrap();
      assert!(n > 0, "round {round}: logger SIGKILL worker exited before PROGRESS:{kill_after} (last={last_reported})");
      if let Some(rest) = line.trim().strip_prefix("PROGRESS:")
        && let Ok(count) = rest.parse::<u64>()
      {
        last_reported = count;
        if count >= kill_after {
          break;
        }
      }
    }

    child.kill().unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.signal(), Some(9), "round {round}: expected worker killed by SIGKILL (9), got {status:?}");

    // Reopen FileExporter after SIGKILL, write post-recovery records, and verify zero errors & distinct inodes.
    let recovered = FileExporter::new(FileExporterConfig::new(&active).with_exporter_config(block_cfg()).with_rotation(RotationPolicy::Size(64)).with_max_files(Some(32))).unwrap();
    let post_sn = last_reported + 10_000 + round * 10;
    for j in 0..4u64 {
      recovered.export(&make_msg(post_sn + j, 1_700_000_100_000 + round * 100 + j, &format!("recovered-r{round}-{j}"))).unwrap();
    }
    recovered.flush();
    recovered.shutdown();
    assert_eq!(recovered.last_error(), None);

    let active_meta = std::fs::metadata(&active).unwrap();
    let mut archive_count = 0usize;
    let mut all_lines = Vec::new();
    for entry in std::fs::read_dir(dir.path()).unwrap() {
      let entry = entry.unwrap();
      let path = entry.path();
      if path != active {
        archive_count += 1;
        let am = std::fs::metadata(&path).unwrap();
        assert_ne!((am.dev(), am.ino()), (active_meta.dev(), active_meta.ino()), "round {round}: archive {:?} shares inode with active log", path);
      }
      for l in read_lines(&path) {
        assert!(l.starts_with("[I] reopen "), "round {round}: corrupted log line in {:?}: {l:?}", path);
        all_lines.push(l);
      }
    }
    assert!(archive_count > 0, "round {round}: expected rotated archive files");
    for j in 0..4u64 {
      let expected = format!("[I] reopen recovered-r{round}-{j}");
      assert!(all_lines.iter().any(|l| l == &expected), "round {round}: missing post-recovery line {expected}");
    }
    start = last_reported + 50;
  }
}

#[test]
fn file_exporter_retention_zero_values_rejected() {
  use std::time::Duration;

  let dir = TempDir::new("file-retention-zero");
  let path = dir.join("app.log");

  let err_age = FileExporter::new(FileExporterConfig::new(&path).with_max_age(Some(Duration::ZERO))).err().expect("max_age=0 must fail");
  assert_eq!(err_age.kind(), io::ErrorKind::InvalidInput);

  let err_bytes = FileExporter::new(FileExporterConfig::new(&path).with_max_total_bytes(Some(0))).err().expect("max_total_bytes=0 must fail");
  assert_eq!(err_bytes.kind(), io::ErrorKind::InvalidInput);
  assert!(!path.exists());
}

#[test]
fn file_exporter_retention_max_age_max_total_bytes_and_combined() {
  use std::time::Duration;

  let archive_entries = |dir: &std::path::Path, base: &str| -> Vec<(String, u64)> {
    let mut out: Vec<_> = std::fs::read_dir(dir)
      .unwrap()
      .filter_map(|e| {
        let e = e.ok()?;
        let name = e.file_name().to_string_lossy().into_owned();
        (name != base).then(|| (name, e.metadata().unwrap().len()))
      })
      .collect();
    out.sort();
    out
  };

  // 1. max_age prunes archives older than 2 days on daily rotation.
  let dir_age = TempDir::new("file-retention-age");
  let path_age = dir_age.join("age.log");
  let exp_age =
    FileExporter::new(FileExporterConfig::new(&path_age).with_exporter_config(block_cfg()).with_rotation(RotationPolicy::Daily).with_max_age(Some(Duration::from_secs(2 * 86_400)))).unwrap();
  let day_ms = 86_400_000u64;
  // Write 1 line per day at exact midnight for days 10..=15 (rotates on days 11, 12, 13, 14, 15).
  for d in 10..=15u64 {
    exp_age.export(&make_msg(d, d * day_ms, &format!("day-{d}"))).unwrap();
  }
  exp_age.flush();
  exp_age.shutdown();
  // On day 15 (ts = 15*day_ms), archives with stamp <= day 12 have age >= 3 days > 2 days and are pruned; days 13 and 14 remain.
  let remaining_age = archive_entries(dir_age.path(), "age.log");
  assert_eq!(remaining_age.len(), 2, "expected only 2 recent archives within max_age: {remaining_age:?}");

  // 2. max_total_bytes caps total retained archive bytes on size rotation.
  let dir_bytes = TempDir::new("file-retention-bytes");
  let path_bytes = dir_bytes.join("bytes.log");
  let exp_bytes = FileExporter::new(FileExporterConfig::new(&path_bytes).with_exporter_config(block_cfg()).with_rotation(RotationPolicy::Size(64)).with_max_total_bytes(Some(160))).unwrap();
  for i in 0..12u64 {
    exp_bytes.export(&make_msg(i + 1, 1_700_000_000_000 + i * 1_000, &format!("payload-line-{i:02}-0123456789abcdef"))).unwrap();
  }
  exp_bytes.flush();
  exp_bytes.shutdown();
  let remaining_bytes = archive_entries(dir_bytes.path(), "bytes.log");
  let total_bytes: u64 = remaining_bytes.iter().map(|(_, b)| *b).sum();
  assert!(!remaining_bytes.is_empty(), "expected at least one archive retained");
  assert!(total_bytes <= 160, "total archive bytes {total_bytes} exceeded max_total_bytes=160: {remaining_bytes:?}");

  // 3. Combined max_files + max_age + max_total_bytes applies strictest bound.
  let dir_combo = TempDir::new("file-retention-combo");
  let path_combo = dir_combo.join("combo.log");
  let exp_combo = FileExporter::new(
    FileExporterConfig::new(&path_combo)
      .with_exporter_config(block_cfg())
      .with_rotation(RotationPolicy::DailyOrSize(64))
      .with_max_files(Some(10))
      .with_max_age(Some(Duration::from_secs(3 * 86_400)))
      .with_max_total_bytes(Some(120)),
  )
  .unwrap();
  for d in 20..=28u64 {
    exp_combo.export(&make_msg(d, d * day_ms + 500, &format!("combo-day-{d:02}-0123456789abcdef0123456789"))).unwrap();
  }
  exp_combo.flush();
  exp_combo.shutdown();
  let remaining_combo = archive_entries(dir_combo.path(), "combo.log");
  let combo_bytes: u64 = remaining_combo.iter().map(|(_, b)| *b).sum();
  assert!(remaining_combo.len() <= 10);
  assert!(combo_bytes <= 120, "combined retention exceeded max_total_bytes=120: {combo_bytes} ({remaining_combo:?})");
}

#[test]
fn file_exporter_max_age_retains_fresh_size_rotated_archives_midday() {
  use std::time::{Duration, UNIX_EPOCH};

  let list_archives = |dir: &std::path::Path, base: &str| -> Vec<String> {
    let mut out: Vec<_> = std::fs::read_dir(dir)
      .unwrap()
      .filter_map(|e| {
        let name = e.ok()?.file_name().to_string_lossy().into_owned();
        (name != base).then_some(name)
      })
      .collect();
    out.sort();
    out
  };

  let day_ms = 86_400_000u64;
  let hour_ms = 3_600_000u64;
  // 2023-11-14T12:00:00Z (12 hours past midnight UTC).
  let noon_ms = 19_675 * day_ms + 12 * hour_ms;
  let pad = "0123456789abcdef0123456789abcdef0123456789";

  // 1. Freshly rotated archives under Size(64) + max_age(1h) at 12:00:00Z are retained for full max_age.
  let dir = TempDir::new("file-retention-midday-size");
  let path = dir.join("app.log");
  let exp = FileExporter::new(FileExporterConfig::new(&path).with_exporter_config(block_cfg()).with_rotation(RotationPolicy::Size(64)).with_max_age(Some(Duration::from_secs(3_600)))).unwrap();

  for i in 0..4u64 {
    exp.export(&make_msg(i + 1, noon_ms + i * 1_000, &format!("midday-{i}-{pad}"))).unwrap();
  }
  exp.flush();
  assert_eq!(
    list_archives(dir.path(), "app.log"),
    vec!["app.log.2023-11-14.000001", "app.log.2023-11-14.000002", "app.log.2023-11-14.000003"],
    "freshly rotated midday archives must not be deleted immediately by max_age"
  );

  // At exactly 13:00:00Z (age == max_age), 000001 is still within max_age.
  exp.export(&make_msg(5, noon_ms + hour_ms, &format!("boundary-{pad}"))).unwrap();
  exp.flush();
  assert_eq!(list_archives(dir.path(), "app.log").len(), 4, "archive at exact max_age boundary must still be retained");

  // Past 13:00:03Z, all four 12:00:00Z..12:00:03Z archives expire and only the 13:00:00Z archive remains.
  exp.export(&make_msg(6, noon_ms + hour_ms + 5_000, &format!("after-expiry-{pad}"))).unwrap();
  exp.flush();
  exp.shutdown();
  assert_eq!(list_archives(dir.path(), "app.log"), vec!["app.log.2023-11-14.000005"], "only expired midday archives should be pruned once now_ms advances past max_age");

  // 2. Startup archive discovery (scan_archives) preserves in-bucket mtime for max_age retention across restarts.
  let restart_dir = TempDir::new("file-retention-midday-restart");
  let restart_path = restart_dir.join("restart.log");
  let pre_existing = restart_dir.join("restart.log.2023-11-14.000001");
  {
    let f = std::fs::File::create(&pre_existing).unwrap();
    f.set_modified(UNIX_EPOCH + Duration::from_millis(noon_ms)).unwrap();
  }
  let exp2 =
    FileExporter::new(FileExporterConfig::new(&restart_path).with_exporter_config(block_cfg()).with_rotation(RotationPolicy::Size(64)).with_max_age(Some(Duration::from_secs(3_600)))).unwrap();
  exp2.export(&make_msg(1, noon_ms + 1_800_000, &format!("restart-a-{pad}"))).unwrap();
  exp2.export(&make_msg(2, noon_ms + 1_801_000, &format!("restart-b-{pad}"))).unwrap();
  exp2.flush();
  assert!(pre_existing.exists(), "pre-existing archive rotated 30m ago must be retained after restart");

  exp2.export(&make_msg(3, noon_ms + hour_ms + 60_000, &format!("restart-c-{pad}"))).unwrap();
  exp2.flush();
  exp2.shutdown();
  assert!(!pre_existing.exists(), "pre-existing archive must be pruned once now_ms exceeds its mtime + max_age");
}

#[test]
fn file_exporter_invalid_archive_date_stamp_does_not_block_age_pruning() {
  use std::time::Duration;

  let dir = TempDir::new("file-retention-invalid-stamp");
  let path = dir.join("app.log");
  let invalid_feb31_seq = dir.join("app.log.1970-02-31.000001");
  let invalid_feb29_seq = dir.join("app.log.1970-02-29.000001");
  let invalid_no_seq = dir.join("app.log.1970-02-31");
  let expired_mar01 = dir.join("app.log.1970-03-01.000001");

  for p in [&invalid_feb31_seq, &invalid_feb29_seq, &invalid_no_seq, &expired_mar01] {
    std::fs::write(p, "seeded\n").unwrap();
  }

  let exp = FileExporter::new(FileExporterConfig::new(&path).with_exporter_config(block_cfg()).with_rotation(RotationPolicy::Size(64)).with_max_age(Some(Duration::from_secs(86_400)))).unwrap();
  let day_ms = 86_400_000u64;
  // 1970-03-03T00:00:00Z (day 61 since 1970-01-01: Jan=31, Feb=28, Mar 1=59, Mar 2=60, Mar 3=61).
  let mar03_ms = 61 * day_ms;
  let pad = "0123456789abcdef0123456789abcdef0123456789";

  exp.export(&make_msg(1, mar03_ms, &format!("mar03-a-{pad}"))).unwrap();
  exp.export(&make_msg(2, mar03_ms + 1_000, &format!("mar03-b-{pad}"))).unwrap();
  exp.flush();
  exp.shutdown();

  assert!(!expired_mar01.exists(), "genuinely expired app.log.1970-03-01.000001 must be pruned despite invalid 1970-02-31 files");
  assert!(invalid_feb31_seq.exists(), "invalid calendar stamp app.log.1970-02-31.000001 must be skipped, not treated as a managed archive");
  assert!(invalid_feb29_seq.exists(), "invalid non-leap stamp app.log.1970-02-29.000001 must be skipped");
  assert!(invalid_no_seq.exists(), "non-archive app.log.1970-02-31 must remain untouched");
  assert!(dir.join("app.log.1970-03-03.000001").exists(), "freshly rotated archive must be retained");
}

#[test]
fn file_exporter_retention_sorts_archives_by_numeric_sequence_on_timestamp_ties() {
  use std::time::{Duration, UNIX_EPOCH};

  let list_archives = |dir: &std::path::Path, base: &str| -> Vec<String> {
    let mut out: Vec<_> = std::fs::read_dir(dir)
      .unwrap()
      .filter_map(|e| {
        let name = e.ok()?.file_name().to_string_lossy().into_owned();
        (name != base).then_some(name)
      })
      .collect();
    out.sort();
    out
  };

  let day_ms = 86_400_000u64;
  // 2023-11-14T12:00:00Z
  let noon_ms = 19_675 * day_ms + 12 * 3_600_000;
  let pad = "0123456789abcdef0123456789abcdef0123456789";

  // 1. Cold-start pruning on timestamp ties: `.2` and `.9` must be pruned before `.10`
  //    (lexicographical filename order would wrongly sort `.10` before `.2`).
  let cold_dir = TempDir::new("file-retention-numeric-cold");
  let cold_path = cold_dir.join("app.log");
  for seq in ["2", "9", "10"] {
    let p = cold_dir.join(format!("app.log.2023-11-14.{seq}"));
    std::fs::write(&p, "seeded\n").unwrap();
    let f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
    f.set_modified(UNIX_EPOCH + Duration::from_millis(noon_ms)).unwrap();
  }
  let exp_cold = FileExporter::new(FileExporterConfig::new(&cold_path).with_exporter_config(block_cfg()).with_rotation(RotationPolicy::Size(64)).with_max_files(Some(2))).unwrap();
  // Two writes at the same timestamp trigger one rotation (producing .000001 at noon_ms).
  exp_cold.export(&make_msg(1, noon_ms, &format!("cold-a-{pad}"))).unwrap();
  exp_cold.export(&make_msg(2, noon_ms, &format!("cold-b-{pad}"))).unwrap();
  exp_cold.flush();
  exp_cold.shutdown();
  // Archives present at prune time all share ts_ms == noon_ms:
  // seq=1 (app.log.2023-11-14.000001), seq=2 (.2), seq=9 (.9), seq=10 (.10).
  // With max_files=2, seq=1 and seq=2 are oldest and pruned; seq=9 and seq=10 remain.
  assert_eq!(list_archives(cold_dir.path(), "app.log"), vec!["app.log.2023-11-14.10", "app.log.2023-11-14.9"]);

  // 2. Runtime rotation crossing 6->7 digit boundary (999999 -> 1000000 -> 1000001) at identical ts_ms:
  //    lexicographical order would put `.1000000` before `.999999` and immediately delete the newest archive.
  let rt_dir = TempDir::new("file-retention-numeric-runtime");
  let rt_path = rt_dir.join("app.log");
  for name in ["app.log.2023-11-14.000001", "app.log.2023-11-14.999999"] {
    let p = rt_dir.join(name);
    std::fs::write(&p, "seeded\n").unwrap();
    let f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
    f.set_modified(UNIX_EPOCH + Duration::from_millis(noon_ms)).unwrap();
  }
  let exp_rt = FileExporter::new(FileExporterConfig::new(&rt_path).with_exporter_config(block_cfg()).with_rotation(RotationPolicy::Size(64)).with_max_files(Some(2))).unwrap();
  // Rotation 1 collides with .000001, scans max seq=999999, creates .1000000 (cold-start prune keeps .999999 and .1000000).
  // Rotation 2 (cached runtime path) creates .1000001 at identical ts_ms; runtime insertion must place .1000001 after .1000000 and prune .999999.
  exp_rt.export(&make_msg(1, noon_ms, &format!("rt-a-{pad}"))).unwrap();
  exp_rt.export(&make_msg(2, noon_ms, &format!("rt-b-{pad}"))).unwrap();
  exp_rt.export(&make_msg(3, noon_ms, &format!("rt-c-{pad}"))).unwrap();
  exp_rt.flush();
  exp_rt.shutdown();
  assert_eq!(list_archives(rt_dir.path(), "app.log"), vec!["app.log.2023-11-14.1000000", "app.log.2023-11-14.1000001"]);
}

#[test]
fn reopen_invalidates_stale_archive_cache_and_prune_rescans_on_external_delete() {
  let list_archives = |dir: &std::path::Path, base: &str| -> Vec<String> {
    let mut out: Vec<_> = std::fs::read_dir(dir)
      .unwrap()
      .filter_map(|e| {
        let name = e.ok()?.file_name().to_string_lossy().into_owned();
        (name != base).then_some(name)
      })
      .collect();
    out.sort();
    out
  };

  let base_ts = 1_700_000_000_000u64;
  let pad = "0123456789abcdef0123456789abcdef0123456789";

  // 1. External deletion without reopen: prune_cached hits NotFound, rescans once, and retains valid archives.
  let dir = TempDir::new("file-prune-external-delete");
  let active = dir.join("app.log");
  let exp = FileExporter::new(FileExporterConfig::new(&active).with_exporter_config(block_cfg()).with_rotation(RotationPolicy::Size(64)).with_max_files(Some(2))).unwrap();

  // 3 writes -> 2 rotations (.000001, .000002), both cached.
  for i in 0..3u64 {
    exp.export(&make_msg(i + 1, base_ts + i * 1_000, &format!("rot-{i}-{pad}"))).unwrap();
  }
  exp.flush();
  let before = list_archives(dir.path(), "app.log");
  assert_eq!(before.len(), 2, "expected 2 archives before external delete: {before:?}");

  // Externally delete the oldest archive (.000001).
  std::fs::remove_file(dir.join(&before[0])).unwrap();

  // Trigger one more rotation (.000003). Without NotFound rescan, stale cache would have count=3 and could
  // mis-track total archive count/bytes; with rescan, both .000002 and .000003 are retained.
  exp.export(&make_msg(4, base_ts + 3_000, &format!("rot-3-{pad}"))).unwrap();
  exp.flush();
  exp.shutdown();

  let after = list_archives(dir.path(), "app.log");
  assert_eq!(after.len(), 2, "rescan on NotFound must retain both surviving archives: {after:?}");
  assert!(after.contains(&before[1]), "surviving archive {} should not have been over-pruned: {after:?}", before[1]);

  // 2. Reopen invalidates cached archive inventory so externally added/removed archives are respected.
  let dir2 = TempDir::new("file-reopen-invalidates-cache");
  let active2 = dir2.join("app.log");
  let exp2 = FileExporter::new(FileExporterConfig::new(&active2).with_exporter_config(block_cfg()).with_rotation(RotationPolicy::Size(64)).with_max_files(Some(2))).unwrap();
  for i in 0..3u64 {
    exp2.export(&make_msg(i + 1, base_ts + i * 1_000, &format!("reopen-rot-{i}-{pad}"))).unwrap();
  }
  exp2.flush();
  let before2 = list_archives(dir2.path(), "app.log");
  assert_eq!(before2.len(), 2);

  // Externally remove both archives, then reopen.
  for name in &before2 {
    std::fs::remove_file(dir2.join(name)).unwrap();
  }
  exp2.reopen().unwrap();

  // Trigger 2 new rotations; both must be retained because reopen cleared the stale archive cache.
  for i in 10..13u64 {
    exp2.export(&make_msg(i, base_ts + i * 1_000, &format!("post-reopen-{i}-{pad}"))).unwrap();
  }
  exp2.flush();
  exp2.shutdown();
  let after2 = list_archives(dir2.path(), "app.log");
  assert_eq!(after2.len(), 2, "expected 2 fresh archives after reopen cleared stale cache: {after2:?}");
}

#[test]
fn file_exporter_gzip_archive_rotation_decompresses_and_prunes() {
  let dir = TempDir::new("file-gzip-rotation");
  let active = dir.join("app.log");
  let exp = FileExporter::new(FileExporterConfig::new(&active).with_exporter_config(block_cfg()).with_rotation(RotationPolicy::Size(128)).with_compress(true).with_max_files(Some(2))).unwrap();

  let pad = "repeated-log-payload-for-compression-".repeat(3);
  let base_ts = 1_700_000_000_000u64;
  for i in 0..5u64 {
    exp.export(&make_msg(i + 1, base_ts + i * 1_000, &format!("gz-line-{i}-{pad}"))).unwrap();
  }
  exp.flush();
  exp.shutdown();

  let list_gz = |p: &std::path::Path| -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(p).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("app.log.")).collect();
    v.sort();
    v
  };

  assert_eq!(exp.last_error(), None);
  let archives = list_gz(dir.path());
  assert_eq!(archives.len(), 2, "max_files=2 must retain exactly 2 compressed archives: {archives:?}");
  for name in &archives {
    assert!(name.ends_with(".gz"), "expected .gz archive, got {name}");
    let raw = std::fs::read(dir.join(name)).unwrap();
    assert!(raw.len() >= 18 && raw[0] == 0x1f && raw[1] == 0x8b && raw[2] == 0x08, "invalid RFC 1952 gzip header in {name}");
    // Verify real gzip decompression matches original log format.
    let out = Command::new("gzip").args(["-dc"]).arg(dir.join(name)).output().expect("gzip -dc must run");
    assert!(out.status.success(), "gzip -dc failed on {name}: {}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("[I] reopen gz-line-") && text.contains(&pad), "decompressed content mismatch in {name}: {text:?}");
    assert!(raw.len() < text.len(), "compressed archive ({}B) should be smaller than raw ({}B)", raw.len(), text.len());
  }

  // Verify retention pruning across restart (scan_archives recognizing existing .gz archives) and max_total_bytes.
  let exp2 = FileExporter::new(FileExporterConfig::new(&active).with_exporter_config(block_cfg()).with_rotation(RotationPolicy::Size(128)).with_compress(true).with_max_files(Some(1))).unwrap();
  exp2.export(&make_msg(10, base_ts + 10_000, &format!("gz-line-10-{pad}"))).unwrap();
  exp2.export(&make_msg(11, base_ts + 11_000, &format!("gz-line-11-{pad}"))).unwrap();
  exp2.flush();
  exp2.shutdown();
  let after = list_gz(dir.path());
  assert_eq!(after.len(), 1, "max_files=1 across restart must prune older .gz archives: {after:?}");
  assert!(after[0].ends_with(".gz"));
}

#[cfg(unix)]
#[test]
fn file_exporter_gzip_rotation_ignores_preplanted_tmp_symlink() {
  use std::os::unix::fs::symlink;

  let dir = TempDir::new("file-gzip-symlink-tmp");
  let outside_dir = TempDir::new("file-gzip-symlink-outside");
  let active = dir.join("app.log");

  // Pre-plant symlinks at the predictable `.gz.tmp` paths for rotations 1 and 2:
  // - Rotation 1 points to an in-directory canary file (which CapDir::create would follow and truncate).
  // - Rotation 2 points to an external canary file outside the log directory.
  let in_dir_canary = dir.join("canary-inside.txt");
  let outside_canary = outside_dir.join("canary-outside.txt");
  let in_dir_sentinel = b"DO-NOT-OVERWRITE-IN-DIR-CANARY\n";
  let outside_sentinel = b"DO-NOT-OVERWRITE-OUTSIDE-CANARY\n";
  std::fs::write(&in_dir_canary, in_dir_sentinel).unwrap();
  std::fs::write(&outside_canary, outside_sentinel).unwrap();

  // Pinned timestamp 1_700_000_000_000 ms is 2023-11-14 UTC.
  let base_ts = 1_700_000_000_000u64;
  let tmp_sym_1 = dir.join("app.log.2023-11-14.000001.gz.tmp");
  let tmp_sym_2 = dir.join("app.log.2023-11-14.000002.gz.tmp");
  symlink("canary-inside.txt", &tmp_sym_1).unwrap();
  symlink(&outside_canary, &tmp_sym_2).unwrap();

  let exp = FileExporter::new(FileExporterConfig::new(&active).with_exporter_config(block_cfg()).with_rotation(RotationPolicy::Size(128)).with_compress(true)).unwrap();
  let pad = "repeated-log-payload-for-symlink-regression-".repeat(3);
  for i in 0..3u64 {
    exp.export(&make_msg(i + 1, base_ts + i * 1_000, &format!("sym-line-{i}-{pad}"))).unwrap();
  }
  exp.flush();
  exp.shutdown();

  assert_eq!(exp.last_error(), None, "gzip rotation must succeed cleanly despite pre-planted .tmp symlinks");
  assert_eq!(std::fs::read(&in_dir_canary).unwrap(), in_dir_sentinel, "in-directory symlink target must not be overwritten");
  assert_eq!(std::fs::read(&outside_canary).unwrap(), outside_sentinel, "external symlink target must not be overwritten");
  assert!(std::fs::symlink_metadata(&tmp_sym_1).unwrap().file_type().is_symlink(), "pre-planted symlink 1 must remain untouched");
  assert!(std::fs::symlink_metadata(&tmp_sym_2).unwrap().file_type().is_symlink(), "pre-planted symlink 2 must remain untouched");

  for (idx, name) in ["app.log.2023-11-14.000001.gz", "app.log.2023-11-14.000002.gz"].into_iter().enumerate() {
    let gz_path = dir.join(name);
    let meta = std::fs::symlink_metadata(&gz_path).unwrap();
    assert!(meta.is_file() && !meta.file_type().is_symlink(), "{name} must be a regular file");
    let out = Command::new("gzip").args(["-dc"]).arg(&gz_path).output().expect("gzip -dc must run");
    assert!(out.status.success(), "gzip -dc failed on {name}: {}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains(&format!("[I] reopen sym-line-{idx}-{pad}")), "unexpected decompressed content in {name}: {text:?}");
  }

  let leftover_tmps: Vec<String> =
    std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with(".cordis-gz-") && n.ends_with(".tmp")).collect();
  assert!(leftover_tmps.is_empty(), "no staging temp files should remain after rotation: {leftover_tmps:?}");
}

#[cfg(unix)]
#[test]
fn file_exporter_gzip_staging_failure_preserves_batch_and_tracks_uncompressed_archive() {
  use std::os::unix::fs::PermissionsExt as _;

  let dir = TempDir::new("file-gzip-staging-fail");
  let active = dir.join("app.log");
  let exp = FileExporter::new(FileExporterConfig::new(&active).with_exporter_config(block_cfg()).with_rotation(RotationPolicy::Size(128)).with_compress(true).with_max_files(Some(2))).unwrap();

  let pad = "repeated-log-payload-for-staging-failure-".repeat(3);
  let base_ts = 1_700_000_000_000u64;

  // Write the first record (>128B) and flush so the next write triggers rotation.
  exp.export(&make_msg(1, base_ts, &format!("before-fail-{pad}"))).unwrap();
  exp.flush();

  // Strip read permission from the active log so renaming it to the uncompressed archive succeeds
  // (rename only needs directory write permission) while stage_gzip_archive fails opening it for read.
  std::fs::set_permissions(&active, std::fs::Permissions::from_mode(0o200)).unwrap();
  if std::fs::File::open(&active).is_ok() {
    // Running as root bypasses DAC read bits; restore perms and re-run as unprivileged UID 65534.
    std::fs::set_permissions(&active, std::fs::Permissions::from_mode(0o644)).unwrap();
    exp.shutdown();
    use std::os::unix::process::CommandExt as _;
    assert!(std::env::var_os("CORDIS_LOGGER_DROPPED_UID").is_none(), "privilege drop failed: subprocess still bypasses DAC permissions with CORDIS_LOGGER_DROPPED_UID set");
    let output = Command::new(std::env::current_exe().unwrap())
      .args(["--exact", "file_reopen::file_exporter_gzip_staging_failure_preserves_batch_and_tracks_uncompressed_archive", "--nocapture"])
      .env("CORDIS_LOGGER_DROPPED_UID", "1")
      .uid(65534)
      .gid(65534)
      .output()
      .unwrap_or_else(|e| panic!("spawn unprivileged UID 65534 probe: {e}"));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "unprivileged probe failed:\nstdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(stdout.contains("1 passed"), "unprivileged probe did not execute target test:\nstdout:\n{stdout}\nstderr:\n{stderr}");
    return;
  }

  // Trigger rotation with record 2: gzip staging must fail, record 2 must NOT be lost,
  // and the uncompressed archive must remain intact and tracked.
  exp.export(&make_msg(2, base_ts + 1_000, &format!("surviving-batch-{pad}"))).unwrap();
  exp.flush();

  assert!(exp.last_error().is_some(), "gzip staging failure must surface via last_error()");
  let active_lines = read_lines(&active);
  assert_eq!(active_lines, vec![format!("[I] reopen surviving-batch-{pad}")], "incoming write batch must not be lost when gzip staging fails");

  let uncompressed = dir.join("app.log.2023-11-14.000001");
  assert!(uncompressed.exists(), "fallback uncompressed archive must remain on disk");
  assert!(!dir.join("app.log.2023-11-14.000001.gz").exists(), "failed gzip archive must not be committed");
  std::fs::set_permissions(&uncompressed, std::fs::Permissions::from_mode(0o644)).unwrap();
  assert_eq!(read_lines(&uncompressed), vec![format!("[I] reopen before-fail-{pad}")]);

  let leftover_tmps: Vec<String> =
    std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with(".cordis-gz-") && n.ends_with(".tmp")).collect();
  assert!(leftover_tmps.is_empty(), "failed gzip staging must clean up temp files: {leftover_tmps:?}");

  // Trigger two more rotations (000002.gz and 000003.gz). Because max_files=2 and the fallback
  // uncompressed 000001 archive was tracked (not stranded), retention must prune 000001.
  exp.export(&make_msg(3, base_ts + 2_000, &format!("after-fail-a-{pad}"))).unwrap();
  exp.export(&make_msg(4, base_ts + 3_000, &format!("after-fail-b-{pad}"))).unwrap();
  exp.flush();
  exp.shutdown();

  assert_eq!(exp.last_error(), None, "subsequent successful rotations must clear last_error()");
  assert!(!uncompressed.exists(), "tracked fallback uncompressed archive must be pruned by max_files=2");
  let mut archives: Vec<String> = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("app.log.")).collect();
  archives.sort();
  assert_eq!(archives, vec!["app.log.2023-11-14.000002.gz", "app.log.2023-11-14.000003.gz"]);
  assert_eq!(read_lines(&active), vec![format!("[I] reopen after-fail-b-{pad}")]);
}

#[test]
fn file_exporter_gzip_rotation_never_overwrites_existing_gz_file_or_symlink() {
  let dir = TempDir::new("file-gzip-no-clobber-gz");
  let active = dir.join("app.log");

  // Pinned timestamp 1_700_000_000_000 ms is 2023-11-14 UTC.
  let base_ts = 1_700_000_000_000u64;
  let existing_gz = dir.join("app.log.2023-11-14.000001.gz");
  let existing_sentinel = b"PREEXISTING-GZ-FILE-SENTINEL\n";
  std::fs::write(&existing_gz, existing_sentinel).unwrap();

  #[cfg(unix)]
  let (outside_dir, outside_canary, sym_gz) = {
    use std::os::unix::fs::symlink;
    let outside = TempDir::new("file-gzip-no-clobber-outside");
    let canary = outside.join("canary.txt");
    std::fs::write(&canary, b"PREEXISTING-GZ-SYMLINK-CANARY\n").unwrap();
    let sym = dir.join("app.log.2023-11-14.000002.gz");
    symlink(&canary, &sym).unwrap();
    (outside, canary, sym)
  };
  #[cfg(unix)]
  let _keep_outside = outside_dir;

  let exp = FileExporter::new(FileExporterConfig::new(&active).with_exporter_config(block_cfg()).with_rotation(RotationPolicy::Size(128)).with_compress(true)).unwrap();
  let pad = "repeated-log-payload-for-gz-no-clobber-".repeat(3);
  exp.export(&make_msg(1, base_ts, &format!("first-gz-{pad}"))).unwrap();
  exp.export(&make_msg(2, base_ts + 1_000, &format!("second-gz-{pad}"))).unwrap();
  exp.flush();
  exp.shutdown();

  assert_eq!(exp.last_error(), None);
  assert_eq!(std::fs::read(&existing_gz).unwrap(), existing_sentinel, "pre-existing .gz file must not be overwritten");
  #[cfg(unix)]
  {
    assert!(std::fs::symlink_metadata(&sym_gz).unwrap().file_type().is_symlink(), "pre-existing .gz symlink must remain a symlink");
    assert_eq!(std::fs::read(&outside_canary).unwrap(), b"PREEXISTING-GZ-SYMLINK-CANARY\n", "pre-existing .gz symlink target must not be overwritten");
  }

  let expected_name = if cfg!(unix) { "app.log.2023-11-14.000003.gz" } else { "app.log.2023-11-14.000002.gz" };
  let rotated_gz = dir.join(expected_name);
  let meta = std::fs::symlink_metadata(&rotated_gz).unwrap();
  assert!(meta.is_file() && !meta.file_type().is_symlink(), "{expected_name} must be a regular file");
  let out = Command::new("gzip").args(["-dc"]).arg(&rotated_gz).output().expect("gzip -dc must run");
  assert!(out.status.success(), "gzip -dc failed on {expected_name}: {}", String::from_utf8_lossy(&out.stderr));
  let text = String::from_utf8(out.stdout).unwrap();
  assert!(text.contains(&format!("[I] reopen first-gz-{pad}")), "unexpected decompressed content in {expected_name}: {text:?}");
  assert_eq!(read_lines(&active), vec![format!("[I] reopen second-gz-{pad}")]);

  let leftover_tmps: Vec<String> =
    std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with(".cordis-gz-") && n.ends_with(".tmp")).collect();
  assert!(leftover_tmps.is_empty(), "no staging temp files should remain: {leftover_tmps:?}");
}

#[cfg(unix)]
#[test]
#[ignore = "worker invoked by file_exporter_sigkill_mid_gzip_rotation_recovers_cleanly"]
fn file_exporter_sigkill_gzip_rotation_worker() {
  use std::io::Write as _;

  let Ok(path) = std::env::var("CORDIS_LOGGER_SIGKILL_GZ_PATH") else { return };
  let start: u64 = std::env::var("CORDIS_LOGGER_SIGKILL_GZ_START").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
  let max_count: u64 = std::env::var("CORDIS_LOGGER_SIGKILL_GZ_MAX").ok().and_then(|s| s.parse().ok()).unwrap_or(2_000);

  let exp = FileExporter::new(FileExporterConfig::new(&path).with_exporter_config(block_cfg()).with_rotation(RotationPolicy::Size(96)).with_compress(true).with_max_files(Some(32))).unwrap();
  let pad = "gzip-sigkill-repeated-payload-".repeat(2);
  let mut stdout = io::stdout().lock();
  for i in start..max_count {
    exp.export(&make_msg(i + 1, 1_700_000_000_000 + i, &format!("gz-rot-{i:05}-{pad}"))).unwrap();
    exp.flush();
    writeln!(stdout, "PROGRESS:{}", i + 1).unwrap();
    stdout.flush().unwrap();
  }
  exp.shutdown();
}

#[cfg(unix)]
#[test]
fn file_exporter_sigkill_mid_gzip_rotation_recovers_cleanly() {
  use std::io::{BufRead as _, BufReader};
  use std::os::unix::fs::{MetadataExt as _, symlink};
  use std::os::unix::process::ExitStatusExt as _;
  use std::process::Stdio;

  let dir = TempDir::new("file-sigkill-gzip-rotation");
  let outside_dir = TempDir::new("file-sigkill-gzip-outside");
  let outside_canary = outside_dir.join("canary.txt");
  let canary_sentinel = b"ORPHAN-SYMLINK-CANARY\n";
  std::fs::write(&outside_canary, canary_sentinel).unwrap();

  let active = dir.join("rot-gz.log");
  let exe = std::env::current_exe().unwrap();

  let mut start = 0u64;
  for round in 0..2u64 {
    let kill_after = start + 12;
    let mut child = Command::new(&exe)
      .args(["--exact", "file_reopen::file_exporter_sigkill_gzip_rotation_worker", "--ignored", "--nocapture"])
      .env("CORDIS_LOGGER_SIGKILL_GZ_PATH", &active)
      .env("CORDIS_LOGGER_SIGKILL_GZ_START", start.to_string())
      .env("CORDIS_LOGGER_SIGKILL_GZ_MAX", (start + 4_000).to_string())
      .stdin(Stdio::null())
      .stdout(Stdio::piped())
      .stderr(Stdio::inherit())
      .spawn()
      .unwrap();

    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    let mut last_reported = start;
    loop {
      line.clear();
      let n = reader.read_line(&mut line).unwrap();
      assert!(n > 0, "round {round}: gzip logger SIGKILL worker exited before PROGRESS:{kill_after} (last={last_reported})");
      if let Some(rest) = line.trim().strip_prefix("PROGRESS:")
        && let Ok(count) = rest.parse::<u64>()
      {
        last_reported = count;
        if count >= kill_after {
          break;
        }
      }
    }

    child.kill().unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.signal(), Some(9), "round {round}: expected worker killed by SIGKILL (9), got {status:?}");

    // Plant an orphaned regular gzip staging temp file (simulating SIGKILL mid-stage_gzip_archive)
    // and a symlinked temp name pointing outside the log directory (which startup cleanup must not follow or remove).
    let orphan_tmp = dir.join(format!(".cordis-gz-999999-{round:016x}.tmp"));
    let symlink_tmp = dir.join(format!(".cordis-gz-symlink-{round:016x}.tmp"));
    std::fs::write(&orphan_tmp, b"partial-truncated-gzip-bytes").unwrap();
    symlink(&outside_canary, &symlink_tmp).unwrap();

    // Reopen FileExporter after SIGKILL: must sweep regular orphan temps, preserve symlink & canary,
    // write post-recovery records, and report zero errors.
    let recovered = FileExporter::new(FileExporterConfig::new(&active).with_exporter_config(block_cfg()).with_rotation(RotationPolicy::Size(96)).with_compress(true).with_max_files(Some(32))).unwrap();
    assert!(!orphan_tmp.exists(), "round {round}: startup recovery must remove orphaned .cordis-gz-*.tmp regular files");
    assert!(std::fs::symlink_metadata(&symlink_tmp).unwrap().file_type().is_symlink(), "round {round}: startup recovery must not follow or delete symlinked .cordis-gz-*.tmp entries");
    assert_eq!(std::fs::read(&outside_canary).unwrap(), canary_sentinel, "round {round}: symlink target outside log dir must remain untouched");

    let post_sn = last_reported + 10_000 + round * 10;
    for j in 0..4u64 {
      recovered.export(&make_msg(post_sn + j, 1_700_000_100_000 + round * 100 + j, &format!("gz-recovered-r{round}-{j}-payload-padding"))).unwrap();
    }
    recovered.flush();
    recovered.shutdown();
    assert_eq!(recovered.last_error(), None);

    let active_meta = std::fs::metadata(&active).unwrap();
    let mut gz_archive_count = 0usize;
    let mut all_lines = Vec::new();
    for entry in std::fs::read_dir(dir.path()).unwrap() {
      let entry = entry.unwrap();
      let path = entry.path();
      let name = entry.file_name().to_string_lossy().into_owned();
      if name.starts_with(".cordis-gz-") && name.ends_with(".tmp") {
        assert!(std::fs::symlink_metadata(&path).unwrap().file_type().is_symlink(), "round {round}: unexpected regular orphan temp file remained: {name}");
        continue;
      }
      if path != active {
        let am = std::fs::symlink_metadata(&path).unwrap();
        assert!(am.is_file() && !am.file_type().is_symlink(), "round {round}: archive {name} must be a regular file");
        assert_ne!((am.dev(), am.ino()), (active_meta.dev(), active_meta.ino()), "round {round}: archive {name} shares inode with active log");
      }
      if name.ends_with(".gz") {
        gz_archive_count += 1;
        let out = Command::new("gzip").args(["-dc"]).arg(&path).output().expect("gzip -dc must run");
        assert!(out.status.success(), "round {round}: corrupt .gz archive {name}: {}", String::from_utf8_lossy(&out.stderr));
        let text = String::from_utf8(out.stdout).unwrap();
        for l in text.lines() {
          assert!(l.starts_with("[I] reopen "), "round {round}: corrupted decompressed line in {name}: {l:?}");
          all_lines.push(l.to_owned());
        }
      } else {
        for l in read_lines(&path) {
          assert!(l.starts_with("[I] reopen "), "round {round}: corrupted log line in {name}: {l:?}");
          all_lines.push(l);
        }
      }
    }
    assert!(gz_archive_count > 0, "round {round}: expected compressed .gz archives after SIGKILL rotation");
    for j in 0..4u64 {
      let expected = format!("[I] reopen gz-recovered-r{round}-{j}-payload-padding");
      assert!(all_lines.iter().any(|l| l == &expected), "round {round}: missing post-recovery line {expected}");
    }
    std::fs::remove_file(&symlink_tmp).unwrap();
    start = last_reported + 50;
  }
}

#[test]
fn file_exporter_startup_cleanup_preserves_locked_live_gzip_temp_and_removes_unlocked_orphan() {
  use std::io::Write as _;

  let dir = TempDir::new("file-gzip-locked-temp");
  let active = dir.join("app.log");
  let live_tmp = dir.join(".cordis-gz-live-0000000000000001.tmp");
  let orphan_tmp = dir.join(".cordis-gz-orphan-0000000000000002.tmp");

  let mut live_file = std::fs::OpenOptions::new().create_new(true).read(true).write(true).open(&live_tmp).unwrap();
  live_file.try_lock().expect("exclusive advisory lock on simulated live gzip temp");
  live_file.write_all(b"in-flight-gzip-staging-bytes").unwrap();
  live_file.flush().unwrap();

  std::fs::write(&orphan_tmp, b"crashed-orphan-gzip-staging-bytes").unwrap();

  let exp = FileExporter::new(FileExporterConfig::new(&active).with_exporter_config(block_cfg()).with_rotation(RotationPolicy::Size(128)).with_compress(true)).unwrap();
  assert!(live_tmp.exists(), "startup cleanup must NOT unlink a .cordis-gz-*.tmp file held by an active advisory lock");
  assert_eq!(std::fs::read(&live_tmp).unwrap(), b"in-flight-gzip-staging-bytes");
  assert!(!orphan_tmp.exists(), "startup cleanup must unlink an unlocked orphan .cordis-gz-*.tmp file");
  exp.shutdown();

  drop(live_file);

  let exp2 = FileExporter::new(FileExporterConfig::new(&active).with_exporter_config(block_cfg()).with_rotation(RotationPolicy::Size(128)).with_compress(true)).unwrap();
  assert!(!live_tmp.exists(), "once the advisory lock is released, startup cleanup must remove the now-orphaned .cordis-gz-*.tmp file");
  exp2.shutdown();
}

#[test]
fn file_exporter_offloads_gzip_and_fsync_to_background_rotation_worker() {
  const CHILD_ENV: &str = "CORDIS_TEST_FILE_ROT_WORKER_CHILD";
  if std::env::var_os(CHILD_ENV).is_some() {
    let dir = TempDir::new("file-rot-worker");
    let active = dir.join("app.log");
    let exp = FileExporter::new(FileExporterConfig::new(&active).with_exporter_config(block_cfg()).with_rotation(RotationPolicy::Size(128)).with_compress(true).with_max_files(Some(4))).unwrap();

    // Before any rotation occurs, the background rotation worker must not be spawned.
    exp.export(&make_msg(1, 1_700_000_000_001, "small-initial")).unwrap();
    exp.flush();
    #[cfg(target_os = "linux")]
    assert!(!has_worker_thread(|n| n == "cordis-file-rot"), "rotation worker must be spawned lazily only on first rotation");

    // Trigger several rotations with compressible payloads; cordis-file offloads gzip + fsync to cordis-file-rot.
    let pad = "compressible-async-rotation-payload-".repeat(4);
    for i in 0..6u64 {
      exp.export(&make_msg(i + 2, 1_700_000_000_010 + i * 1_000, &format!("rot-{i}-{pad}"))).unwrap();
    }
    exp.flush();
    #[cfg(target_os = "linux")]
    assert!(has_worker_thread(|n| n == "cordis-file-rot"), "expected cordis-file-rot background worker thread after rotation");

    // Shutdown must drain all queued rotations and join cordis-file-rot cleanly.
    exp.shutdown();
    #[cfg(target_os = "linux")]
    assert!(!has_worker_thread(|n| n == "cordis-file-rot"), "cordis-file-rot must exit cleanly on shutdown");
    assert_eq!(exp.last_error(), None);

    let mut archives: Vec<String> = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("app.log.")).collect();
    archives.sort();
    assert_eq!(archives.len(), 4, "expected 4 compressed archives retained: {archives:?}");
    for name in &archives {
      assert!(name.ends_with(".gz"), "expected .gz archive, got {name}");
      let out = Command::new("gzip").args(["-dc"]).arg(dir.join(name)).output().expect("gzip -dc must run");
      assert!(out.status.success(), "gzip -dc failed on {name}: {}", String::from_utf8_lossy(&out.stderr));
    }
    std::process::exit(0);
  }

  let exe = std::env::current_exe().unwrap();
  let status =
    Command::new(exe).args(["--exact", "file_reopen::file_exporter_offloads_gzip_and_fsync_to_background_rotation_worker", "--nocapture", "--test-threads=1"]).env(CHILD_ENV, "1").status().unwrap();
  assert!(status.success(), "child test failed: {status:?}");
}
