use std::sync::{Arc, Mutex};

use cordis_logger::{Exporter, ExporterConfig, FileExporter, FileExporterConfig, LoggerType, OutputFormat, RotationPolicy};

use crate::common::{DAY_MS, TempDirGuard, decode_postcard_frames, info_message, list_rotated, make_message, utc_day_now};

#[test]
fn file_exporter_formats_size_and_daily_rotation() {
  assert_eq!(RotationPolicy::parse("none").unwrap(), RotationPolicy::None);
  assert_eq!(RotationPolicy::parse("daily").unwrap(), RotationPolicy::Daily);
  assert_eq!(RotationPolicy::parse("size:64kb").unwrap(), RotationPolicy::Size(64 * 1024));
  assert_eq!(RotationPolicy::parse("daily-or-size:1mb").unwrap(), RotationPolicy::DailyOrSize(1024 * 1024));
  assert!(RotationPolicy::parse("size:0").is_err());
  assert!(RotationPolicy::parse("invalid").is_err());

  #[cfg(feature = "json")]
  {
    // Size rotation with JSON format and max_files pruning.
    let dir = TempDirGuard::new("test");
    let log_path = dir.join("app.log");
    let cfg = FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(40)).with_max_files(2).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json));
    let exporter = FileExporter::new(cfg).expect("create file exporter");

    for i in 0..5u64 {
      exporter.export(&make_message(i + 1, 1_700_000_000_000 + i, "app", LoggerType::Info, &format!("line-{i}-payload"))).expect("write json log");
    }
    exporter.flush();

    let rotated = list_rotated(&dir, "app.log.");
    assert!((1..=2).contains(&rotated.len()), "expected 1..=2 rotated files, got {rotated:?}");
    assert!(std::fs::read_to_string(&log_path).expect("read active log").contains("line-4-payload"));
  }

  // Daily rotation and length-prefixed Postcard framing.
  let dir2 = TempDirGuard::new("test");
  let postcard_path = dir2.join("events.bin");
  let cfg2 = FileExporterConfig::new(&postcard_path).with_rotation(RotationPolicy::Daily).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Postcard));
  let exporter2 = FileExporter::new(cfg2).expect("create postcard file exporter");

  let now_day = utc_day_now();
  let first = make_message(1, now_day * DAY_MS + 1_000, "app", LoggerType::Info, "day-0");
  let next_day = make_message(2, (now_day + 1) * DAY_MS + 1_000, "app", LoggerType::Info, "day-1");
  exporter2.export(&first).expect("write day 0");
  exporter2.export(&next_day).expect("write day 1");
  exporter2.flush();

  assert!(!list_rotated(&dir2, "events.bin.").is_empty(), "expected daily rotated file");
  let frames = decode_postcard_frames(&std::fs::read(&postcard_path).expect("read active postcard log"));
  assert_eq!(frames, vec![next_day]);
}

#[cfg(feature = "json")]
#[test]
fn concurrent_file_exporter_rotation_respects_max_files() {
  let dir = TempDirGuard::new("concurrent-rot");
  let log_path = dir.join("concurrent.log");
  let cfg = FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(160)).with_max_files(3).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json));
  let exporter = Arc::new(FileExporter::new(cfg).expect("create file exporter"));

  let handles: Vec<_> = (0..4u64)
    .map(|t| {
      let exp = Arc::clone(&exporter);
      std::thread::spawn(move || {
        for i in 0..25u64 {
          exp.export(&make_message(t * 100 + i + 1, 1_700_000_000_000 + i, "worker", LoggerType::Info, &format!("thread-{t}-msg-{i}-payload"))).expect("concurrent export");
        }
      })
    })
    .collect();
  for h in handles {
    h.join().unwrap();
  }
  exporter.flush();

  let rotated = list_rotated(&dir, "concurrent.log.");
  assert!((1..=3).contains(&rotated.len()), "expected 1..=3 rotated files, got {rotated:?}");
  for line in std::fs::read_to_string(&log_path).expect("read active log").lines() {
    let parsed: serde_json::Value = serde_json::from_str(line).expect("each active log line must be valid JSON");
    assert_eq!(parsed["name"], "worker");
  }
}

#[test]
fn file_exporter_numeric_rotation_retains_newest_past_ten_and_daily_or_size() {
  let now_day = utc_day_now();

  // 1. Trigger 13 size rotations (seq 1..=13) with max_files(3).
  // Lexicographic sort would wrongly retain .7/.8/.9; numeric (day, seq) must retain .11/.12/.13.
  let dir = TempDirGuard::new("rot-num");
  let log_path = dir.join("app.log");
  let cfg = FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(20)).with_max_files(3).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Pretty));
  let exporter = FileExporter::new(cfg).expect("create file exporter");

  for i in 0..14u64 {
    exporter.export(&make_message(i + 1, now_day * DAY_MS + i, "app", LoggerType::Info, &format!("payload-record-{i:02}-padding"))).expect("export rotated record");
  }
  exporter.flush();

  let expected = vec![format!("app.log.{now_day}.11"), format!("app.log.{now_day}.12"), format!("app.log.{now_day}.13")];
  assert_eq!(list_rotated(&dir, "app.log."), expected, "must retain numerically newest archives 11, 12, 13");
  assert!(std::fs::read_to_string(dir.join(format!("app.log.{now_day}.11"))).unwrap().contains("payload-record-10"));
  assert!(std::fs::read_to_string(dir.join(format!("app.log.{now_day}.13"))).unwrap().contains("payload-record-12"));
  assert!(std::fs::read_to_string(&log_path).unwrap().contains("payload-record-13"));

  // 2. DailyOrSize across both size limit and a digit-width day rollover (now_day -> 100_000).
  let dir2 = TempDirGuard::new("rot-num");
  let log_path2 = dir2.join("combo.log");
  let cfg2 = FileExporterConfig::new(&log_path2).with_rotation(RotationPolicy::DailyOrSize(32)).with_max_files(2).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Pretty));
  let exporter2 = FileExporter::new(cfg2).expect("create daily-or-size exporter");

  let future_day: u64 = 100_000;
  let events = [
    (now_day, "day-a-size-0-long-payload"),
    (now_day, "day-a-size-1-long-payload"),
    (now_day, "day-a-size-2-long-payload"),
    (future_day, "day-b-roll-0-long-payload"),
    (future_day, "day-b-size-1-long-payload"),
  ];
  for (idx, (day, text)) in events.iter().enumerate() {
    exporter2.export(&info_message((idx + 1) as u64, day * DAY_MS + idx as u64, text)).expect("export daily-or-size record");
  }
  exporter2.flush();

  let mut expected2 = vec![format!("combo.log.{now_day}.3"), format!("combo.log.{future_day}.1")];
  expected2.sort();
  assert_eq!(list_rotated(&dir2, "combo.log."), expected2, "must stamp rollover with prior day, reset seq on future_day, and retain newest archives numerically");

  // 3. max_files(0) prunes all rotated files while keeping the active file.
  let dir3 = TempDirGuard::new("rot-num");
  let log_path3 = dir3.join("zero.log");
  let exporter3 = FileExporter::new(FileExporterConfig::new(&log_path3).with_rotation(RotationPolicy::Size(16)).with_max_files(0)).expect("create zero-retention exporter");
  for i in 0..3u64 {
    exporter3.export(&make_message(i + 1, now_day * DAY_MS + i, "z", LoggerType::Info, &format!("zero-retention-msg-{i}"))).expect("export zero-retention");
  }
  exporter3.flush();
  let rotated3 = list_rotated(&dir3, "zero.log.");
  assert!(rotated3.is_empty(), "max_files(0) must prune all rotated files, got {rotated3:?}");
  assert!(std::fs::read_to_string(&log_path3).unwrap().contains("zero-retention-msg-2"));
}

#[test]
fn file_exporter_same_day_restart_and_collision_avoidance() {
  let dir = TempDirGuard::new("restart");
  let log_path = dir.join("app.log");
  let now_day = utc_day_now();
  let msg = |sn: u64, text: &str| info_message(sn, now_day * DAY_MS + sn, text);

  // First process run: trigger one rotation creating app.log.{now_day}.1.
  {
    let exporter = FileExporter::new(FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(20))).expect("create initial exporter");
    exporter.export(&msg(1, "run1-first-record-payload")).unwrap();
    exporter.export(&msg(2, "run1-second-record-payload")).unwrap();
    exporter.flush();
  }
  let archive1 = dir.join(format!("app.log.{now_day}.1"));
  assert!(archive1.is_file(), "expected {archive1:?} after first rotation");
  let archive1_content = std::fs::read_to_string(&archive1).unwrap();
  assert!(archive1_content.contains("run1-first-record-payload"));

  // Restart on the same UTC day: next rotation must create .2 and preserve .1.
  let exporter = FileExporter::new(FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(20))).expect("reopen exporter on same day");
  exporter.export(&msg(3, "run2-first-record-payload")).unwrap();
  exporter.flush();

  let archive2 = dir.join(format!("app.log.{now_day}.2"));
  assert!(archive2.is_file(), "same-day restart must rotate to .2");
  assert_eq!(std::fs::read_to_string(&archive1).unwrap(), archive1_content, ".1 archive must not be overwritten");
  assert!(std::fs::read_to_string(&archive2).unwrap().contains("run1-second-record-payload"));

  // Pre-existing collision at .3 on disk must be skipped without overwriting, advancing to .4.
  let archive3 = dir.join(format!("app.log.{now_day}.3"));
  std::fs::write(&archive3, "external-preexisting-archive-3\n").unwrap();
  exporter.export(&msg(4, "run2-second-record-payload")).unwrap();
  exporter.flush();

  let archive4 = dir.join(format!("app.log.{now_day}.4"));
  assert_eq!(std::fs::read_to_string(&archive3).unwrap(), "external-preexisting-archive-3\n", "pre-existing .3 archive must not be overwritten");
  assert!(archive4.is_file(), "rotation must advance past collision to .4");
  assert!(std::fs::read_to_string(&archive4).unwrap().contains("run2-first-record-payload"));
}

#[test]
fn file_exporter_midnight_rollover_stamps_prior_day_and_resets_sequence() {
  let dir = TempDirGuard::new("rollover");
  let log_path = dir.join("app.log");
  let now_day = utc_day_now();
  let next_day = now_day + 1;
  let day_after = now_day + 2;

  // Pre-seed an archive on day_after to verify rollover picks up existing max seq for the new day.
  let preseeded = dir.join(format!("app.log.{day_after}.5"));
  std::fs::write(&preseeded, "preseeded-day-after-5\n").unwrap();

  let exporter = FileExporter::new(FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::DailyOrSize(24))).expect("create daily-or-size exporter");

  // Day 0: write two records -> size rotation produces .{now_day}.1, active holds day0-rec2.
  exporter.export(&info_message(1, now_day * DAY_MS + 1, "day0-rec1-long-payload")).unwrap();
  exporter.export(&info_message(2, now_day * DAY_MS + 2, "day0-rec2-long-payload")).unwrap();

  // Midnight rollover to next_day: active file must be stamped .{now_day}.2, NOT .{next_day}.*!
  exporter.export(&info_message(3, next_day * DAY_MS + 3, "day1-rec1-long-payload")).unwrap();
  exporter.flush();
  assert!(dir.join(format!("app.log.{now_day}.2")).is_file(), "rollover must stamp prior day");
  assert!(std::fs::read_to_string(dir.join(format!("app.log.{now_day}.2"))).unwrap().contains("day0-rec2-long-payload"));
  assert!(!dir.join(format!("app.log.{next_day}.1")).exists(), "next_day must not have an archive yet");

  // Size rotation on next_day: sequence must have reset to 0, so this creates .{next_day}.1.
  exporter.export(&info_message(4, next_day * DAY_MS + 4, "day1-rec2-long-payload")).unwrap();
  exporter.flush();
  assert!(dir.join(format!("app.log.{next_day}.1")).is_file(), "sequence must reset to 1 on new day");
  assert!(std::fs::read_to_string(dir.join(format!("app.log.{next_day}.1"))).unwrap().contains("day1-rec1-long-payload"));

  // Rollover to day_after (which already has .5 on disk): archives next_day to .2, then next rotation on day_after uses .6.
  exporter.export(&info_message(5, day_after * DAY_MS + 5, "day2-rec1-long-payload")).unwrap();
  exporter.flush();
  assert!(dir.join(format!("app.log.{next_day}.2")).is_file());
  exporter.export(&info_message(6, day_after * DAY_MS + 6, "day2-rec2-long-payload")).unwrap();
  exporter.flush();

  assert_eq!(std::fs::read_to_string(&preseeded).unwrap(), "preseeded-day-after-5\n");
  assert!(dir.join(format!("app.log.{day_after}.6")).is_file(), "rollover into day with existing .5 must advance to .6");
}

#[test]
fn file_exporter_prune_rotated_preserves_unrelated_sibling_files() {
  let dir = TempDirGuard::new("prune-siblings");
  let log_path = dir.join("app.log");

  // Create unrelated sibling files sharing the `app.log.` prefix and malformed numeric-like names.
  let siblings = [
    ("app.log.lock", "lock-content"),
    ("app.log.bak", "bak-content"),
    ("app.log.meta", "meta-content"),
    ("app.log.old", "old-content"),
    ("app.log.100.1.bak", "trailing-ext"),
    ("app.log.+100.1", "plus-sign"),
    ("app.log.100.", "empty-seq"),
    ("app.log..1", "empty-day"),
  ];
  for (name, content) in siblings {
    std::fs::write(dir.join(name), content).unwrap();
  }

  let now_day = utc_day_now();
  let exporter = FileExporter::new(FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(20)).with_max_files(1)).expect("create exporter with max_files=1");
  for i in 0..4u64 {
    exporter.export(&make_message(i + 1, now_day * DAY_MS + i, "app", LoggerType::Info, &format!("prune-record-{i}-padding-payload"))).unwrap();
  }
  exporter.flush();

  // Only the single newest valid archive (.3) remains; older valid archives (.1, .2) are pruned.
  assert!(!dir.join(format!("app.log.{now_day}.1")).exists());
  assert!(!dir.join(format!("app.log.{now_day}.2")).exists());
  assert!(dir.join(format!("app.log.{now_day}.3")).is_file());

  for (name, content) in siblings {
    assert_eq!(std::fs::read_to_string(dir.join(name)).expect("sibling must remain intact"), content, "sibling {name} was altered or deleted");
  }
}

#[test]
fn file_exporter_restart_continuity_and_sibling_preservation_edge_cases() {
  let dir = TempDirGuard::new("hardening");
  let log_path = dir.join("app.log");

  // Extra malformed sibling names including trailing segments, negative signs, and u64 overflow.
  let siblings =
    [("app.log.2026.1.tmp", "tmp-sibling"), ("app.log.-1.2", "neg-day-sibling"), ("app.log.2026.-2", "neg-seq-sibling"), ("app.log.99999999999999999999999999999.1", "overflow-day-sibling")];
  for (name, content) in siblings {
    std::fs::write(dir.join(name), content).unwrap();
  }

  let now_day = utc_day_now();
  let msg = |sn: u64, text: &str| info_message(sn, now_day * DAY_MS + sn, text);

  // Run 1: create .1 and .2 with max_files(2).
  {
    let exporter = FileExporter::new(FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(20)).with_max_files(2)).expect("create run1 exporter");
    exporter.export(&msg(1, "run1-rec1-padding-payload")).unwrap();
    exporter.export(&msg(2, "run1-rec2-padding-payload")).unwrap();
    exporter.export(&msg(3, "run1-rec3-padding-payload")).unwrap();
    exporter.flush();
  }
  assert!(dir.join(format!("app.log.{now_day}.1")).is_file());
  assert!(dir.join(format!("app.log.{now_day}.2")).is_file());

  // Run 2 (same-day restart with max_files=2): rotates active log to .3, prunes .1, preserves .2 & .3 and all siblings.
  {
    let exporter = FileExporter::new(FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(20)).with_max_files(2)).expect("create run2 exporter");
    exporter.export(&msg(4, "run2-rec1-padding-payload")).unwrap();
    exporter.flush();
  }
  assert!(!dir.join(format!("app.log.{now_day}.1")).exists(), ".1 should be pruned by max_files(2)");
  assert!(dir.join(format!("app.log.{now_day}.2")).is_file(), ".2 must be preserved across restart");
  assert!(dir.join(format!("app.log.{now_day}.3")).is_file(), "restart must advance sequence to .3");
  for (name, content) in siblings {
    assert_eq!(std::fs::read_to_string(dir.join(name)).expect("sibling must remain intact"), content, "sibling {name} was altered or deleted");
  }
}

#[test]
fn temp_dir_guard_cleans_up_on_drop_and_panic() {
  let normal_path = {
    let dir = TempDirGuard::new("guard-drop");
    let file = dir.join("probe.txt");
    std::fs::write(&file, "ok").unwrap();
    assert!(file.is_file());
    dir.to_path_buf()
  };
  assert!(!normal_path.exists(), "TempDirGuard must remove directory on normal drop");

  let panic_path = Arc::new(Mutex::new(None));
  let panic_path_ref = Arc::clone(&panic_path);
  let res = std::panic::catch_unwind(move || {
    let dir = TempDirGuard::new("guard-panic");
    std::fs::write(dir.join("probe.txt"), "panic").unwrap();
    *panic_path_ref.lock().unwrap() = Some(dir.to_path_buf());
    panic!("simulated test failure");
  });
  assert!(res.is_err());
  let created = panic_path.lock().unwrap().clone().expect("path recorded before panic");
  assert!(!created.exists(), "TempDirGuard must remove directory on panic unwind");
}

#[test]
fn file_exporter_skips_directory_collisions_during_rotation() {
  let dir = TempDirGuard::new("dir-collision");
  let log_path = dir.join("app.log");
  let now_day = utc_day_now();

  // Pre-populate .1 (empty dir), .2 (non-empty dir), .3 (regular file), and on unix .4 (symlink).
  let empty_dir = dir.join(format!("app.log.{now_day}.1"));
  let nonempty_dir = dir.join(format!("app.log.{now_day}.2"));
  let regular_file = dir.join(format!("app.log.{now_day}.3"));
  std::fs::create_dir(&empty_dir).expect("create empty dir collision");
  std::fs::create_dir(&nonempty_dir).expect("create non-empty dir collision");
  std::fs::write(nonempty_dir.join("keep.txt"), "keep").expect("populate non-empty dir");
  std::fs::write(&regular_file, "existing-file\n").expect("create file collision");

  #[cfg(unix)]
  let expected_seq = {
    let symlink_target = dir.join("target.txt");
    std::fs::write(&symlink_target, "symlink-target\n").expect("write symlink target");
    std::os::unix::fs::symlink(&symlink_target, dir.join(format!("app.log.{now_day}.4"))).expect("create symlink collision");
    5u64
  };
  #[cfg(not(unix))]
  let expected_seq = 4u64;

  // Create exporter first, then add another directory at the next sequence slot at runtime.
  let exporter = FileExporter::new(FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(20)).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Pretty)))
    .expect("create file exporter");
  let runtime_dir = dir.join(format!("app.log.{now_day}.{expected_seq}"));
  std::fs::create_dir(&runtime_dir).expect("create runtime dir collision");
  std::fs::write(runtime_dir.join("inner"), "preserve").expect("populate runtime dir");

  exporter.export(&make_message(1, now_day * DAY_MS + 1, "rot", LoggerType::Info, "first-payload-over-20-bytes")).expect("first write");
  exporter.export(&make_message(2, now_day * DAY_MS + 2, "rot", LoggerType::Info, "second-payload-triggers-rotation")).expect("second write");
  exporter.flush();

  assert!(exporter.last_error().is_none(), "rotation must skip runtime directory collision cleanly, got {:?}", exporter.last_error());
  assert!(empty_dir.is_dir() && nonempty_dir.is_dir() && runtime_dir.is_dir());
  let rotated = dir.join(format!("app.log.{now_day}.{}", expected_seq + 1));
  assert!(rotated.is_file(), "rotation must advance past runtime directory collision to seq {}", expected_seq + 1);
  assert!(std::fs::read_to_string(&rotated).unwrap().contains("first-payload-over-20-bytes"));
}

#[cfg(unix)]
mod unix {
  use std::os::unix::fs::{PermissionsExt as _, symlink};
  use std::sync::Arc;

  use cordis_logger::{Exporter, ExporterConfig, FileExporter, FileExporterConfig, LoggerLevel, OutputFormat, RotationPolicy};

  use crate::common::{DAY_MS, RecordingExporter, TempDirGuard, info_message, list_rotated, service_clean, utc_day_now};

  #[test]
  fn file_exporter_new_rejects_symlink_without_modifying_target() {
    let dir = TempDirGuard::new("nofollow-new-symlink");
    let target = dir.join("target.txt");
    let link = dir.join("app.log");
    std::fs::write(&target, "sentinel-content\n").expect("write sentinel target");
    symlink(&target, &link).expect("create symlink");

    let err = FileExporter::new(FileExporterConfig::new(&link)).err().expect("FileExporter::new must reject symlink");
    assert_ne!(err.kind(), std::io::ErrorKind::NotFound, "unexpected error kind: {err}");
    assert_eq!(std::fs::read_to_string(&target).expect("read sentinel target"), "sentinel-content\n", "symlink target must not be modified");

    // Dangling symlink must also be rejected without creating its target.
    let missing_target = dir.join("missing.txt");
    let dangling = dir.join("dangling.log");
    symlink(&missing_target, &dangling).expect("create dangling symlink");
    assert!(FileExporter::new(FileExporterConfig::new(&dangling)).is_err(), "FileExporter::new must reject dangling symlink");
    assert!(!missing_target.exists(), "dangling symlink target must not be created");
  }

  #[test]
  fn file_exporter_rotation_rejects_symlink_swapped_before_rotation() {
    let dir = TempDirGuard::new("nofollow-rotate-symlink");
    let log_path = dir.join("app.log");
    let target = dir.join("target.txt");
    std::fs::write(&target, "do-not-touch\n").expect("write sentinel target");

    let cfg = FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(16)).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Pretty));
    let exporter = FileExporter::new(cfg).expect("create regular file exporter");

    let ts = 20_000 * DAY_MS;
    exporter.export(&info_message(1, ts, "initial-record-exceeding-limit")).expect("initial export");
    exporter.flush();

    // Swap the regular log file with a symlink before the next rotation-triggering export.
    std::fs::remove_file(&log_path).expect("remove original log file");
    symlink(&target, &log_path).expect("place symlink at log path");

    exporter.export(&info_message(2, ts + 1, "post-swap-record")).expect("enqueue post-swap record");
    exporter.flush();
    assert!(exporter.last_error().is_some(), "rotation must reject a symlink swapped into place");
    assert_eq!(std::fs::read_to_string(&target).expect("read sentinel target"), "do-not-touch\n", "symlink target must remain unmodified after rejected rotation");
    assert!(list_rotated(&dir, "app.log.").is_empty(), "symlink must not be renamed into a rotated archive");
  }

  #[test]
  fn file_exporter_new_rejects_non_regular_files() {
    let dir = TempDirGuard::new("nofollow-non-regular");

    // 1. Directory path must be rejected.
    let subdir = dir.join("dir.log");
    std::fs::create_dir(&subdir).expect("create subdir");
    assert!(FileExporter::new(FileExporterConfig::new(&subdir)).is_err(), "FileExporter::new must reject a directory");

    // 2. Character device (/dev/null) must be rejected with InvalidInput via meta.is_file().
    let dev_null = std::path::Path::new("/dev/null");
    if dev_null.exists() {
      let err = FileExporter::new(FileExporterConfig::new(dev_null)).err().expect("FileExporter::new must reject /dev/null");
      assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "expected InvalidInput for /dev/null, got {err}");
    }

    // 3. FIFO must be rejected immediately without blocking (O_NONBLOCK + is_file).
    let fifo = dir.join("pipe.log");
    let status = std::process::Command::new("mkfifo").arg(&fifo).status().expect("invoke mkfifo");
    assert!(status.success(), "mkfifo must succeed");
    assert!(FileExporter::new(FileExporterConfig::new(&fifo)).is_err(), "FileExporter::new must reject a FIFO without blocking");
  }

  #[test]
  fn file_exporter_rotation_recovers_after_external_removal_and_propagates_rename_errors() {
    use std::os::unix::process::CommandExt as _;
    use std::process::Command;

    let uid_out = Command::new("id").arg("-u").output().expect("run id -u");
    assert!(uid_out.status.success(), "id -u failed");
    let uid: u32 = String::from_utf8_lossy(&uid_out.stdout).trim().parse().expect("parse uid");
    if uid == 0 && std::env::var_os("CORDIS_LOGGER_UNPRIV_CHILD").is_none() {
      let exe = std::env::current_exe().expect("current_exe");
      let status = Command::new(exe)
        .args(["--exact", "file_exporter::unix::file_exporter_rotation_recovers_after_external_removal_and_propagates_rename_errors", "--nocapture"])
        .env("CORDIS_LOGGER_UNPRIV_CHILD", "1")
        .uid(65534)
        .gid(65534)
        .status()
        .expect("spawn unprivileged child test");
      assert!(status.success(), "unprivileged child test failed: {status}");
      return;
    }

    let dir = TempDirGuard::new("nofollow-external-removal");
    let log_path = dir.join("recover.log");
    let cfg = FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(16)).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Pretty));
    let exporter = FileExporter::new(cfg).expect("create file exporter");

    let day = utc_day_now();
    let ts = day * DAY_MS;
    exporter.export(&info_message(1, ts, "first-record-over-16-bytes")).expect("first export");
    exporter.flush();

    // Remove the active log file externally before rotation.
    std::fs::remove_file(&log_path).expect("remove log file externally");
    exporter.export(&info_message(2, ts + 1, "recovered-after-removal")).expect("rotation must recover when active log was externally removed");
    exporter.flush();

    assert!(std::fs::symlink_metadata(&log_path).expect("stat recreated log").is_file(), "recreated log path must be a regular file");
    let content = std::fs::read_to_string(&log_path).expect("read recreated log");
    assert!(content.contains("recovered-after-removal"), "recreated log must contain the post-rotation record, got {content:?}");

    // A directory occupying the next rotation target (seq 2) must be skipped cleanly to seq 3.
    let blocking_dir = dir.join(format!("recover.log.{day}.2"));
    std::fs::create_dir(&blocking_dir).expect("create blocking dir");
    std::fs::write(blocking_dir.join("keep"), "x").expect("populate blocking dir");

    exporter.export(&info_message(3, ts + 2, "skip-dir-collision-record")).expect("enqueue record past dir collision");
    exporter.flush();
    assert!(exporter.last_error().is_none(), "directory collision must be skipped without error, got {:?}", exporter.last_error());
    assert!(blocking_dir.is_dir(), "existing directory must remain untouched");
    assert!(dir.join(format!("recover.log.{day}.3")).is_file(), "rotation must advance past directory collision to seq 3");

    // Unexpected fs::rename permission errors must still be recorded without advancing seq.
    let ro = std::fs::Permissions::from_mode(0o555);
    let rw = std::fs::Permissions::from_mode(0o755);
    std::fs::set_permissions(&dir, ro).expect("make dir read-only");
    let write_blocked = std::fs::File::create(dir.join("perm-probe")).is_err();
    assert!(write_blocked, "read-only directory must block file creation when running unprivileged");

    exporter.export(&info_message(4, ts + 3, "readonly-dir-rename-fail")).expect("enqueue record with read-only dir");
    exporter.flush();
    assert!(exporter.last_error().is_some(), "unexpected fs::rename error must be recorded");

    std::fs::set_permissions(&dir, rw).expect("restore dir permissions");
    let surfaced = exporter.export(&info_message(5, ts + 4, "unblocked-rotation-record")).expect_err("latched rename error must surface on next enqueue");
    assert!(!surfaced.is_empty());
    exporter.flush();
    assert!(exporter.last_error().is_none(), "successful rotation must clear last_error");
    assert!(dir.join(format!("recover.log.{day}.4")).is_file(), "rotation sequence counter must not advance on failed rename; expected seq 4 archive");
  }

  #[test]
  fn file_exporter_prune_rotated_skips_symlinks_without_modifying_target() {
    let dir = TempDirGuard::new("nofollow-prune-symlink");
    let log_path = dir.join("app.log");
    let target = dir.join("sentinel.txt");
    std::fs::write(&target, "do-not-delete\n").expect("write sentinel");

    let now_day = utc_day_now();
    let symlink_archive = dir.join(format!("app.log.{now_day}.1"));
    let regular_old = dir.join(format!("app.log.{now_day}.2"));
    symlink(&target, &symlink_archive).expect("create rotated archive symlink");
    std::fs::write(&regular_old, "old-regular-archive\n").expect("write old regular archive");

    let exporter = FileExporter::new(FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(20)).with_max_files(1)).expect("create file exporter");
    for i in 0..3u64 {
      exporter.export(&info_message(i + 1, now_day * DAY_MS + i, &format!("prune-symlink-payload-{i}"))).expect("enqueue");
    }
    exporter.flush();

    assert!(std::fs::symlink_metadata(&symlink_archive).expect("symlink archive must remain").file_type().is_symlink());
    assert_eq!(std::fs::read_to_string(&target).expect("read sentinel"), "do-not-delete\n");
    assert!(!regular_old.exists(), "older regular archive must be pruned");
  }

  #[test]
  fn file_exporter_surfaces_errors_through_service_with_recovery() {
    let svc_dir = TempDirGuard::new("file-svc-errors");
    let svc_log = svc_dir.join("svc.log");
    let sentinel = svc_dir.join("sentinel.txt");
    std::fs::write(&sentinel, "untouched\n").expect("write sentinel");

    let svc = service_clean();
    let observer = Arc::new(RecordingExporter::new(ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8())));
    let file_exp = Arc::new(
      FileExporter::new(FileExporterConfig::new(&svc_log).with_rotation(RotationPolicy::Size(16)).with_exporter_config(ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8())))
        .expect("create service file exporter"),
    );
    svc.register_exporter(observer.clone());
    svc.register_exporter(file_exp.clone());

    let log = svc.logger("svc");
    log.info(vec!["seed-over-16-bytes-for-rotation".into()]);
    svc.flush();

    // Swap active file with symlink so rotation fails with InvalidInput.
    std::fs::remove_file(&svc_log).expect("remove active log");
    symlink(&sentinel, &svc_log).expect("swap symlink");

    log.info(vec!["trigger-rotation-error".into()]);
    svc.flush();
    assert!(file_exp.last_error().is_some());

    // Subsequent logs surface the latched error once and suppress duplicates.
    log.info(vec!["surface-1".into()]);
    log.info(vec!["surface-2".into()]);
    svc.flush();
    assert_eq!(observer.error_report_count(), 1, "file exporter failure must emit one logger error report");

    // Remove symlink so FileExporter recovers on next rotation, then verify a second outage reports again.
    std::fs::remove_file(&svc_log).expect("remove symlink");
    log.info(vec!["recover-rotation-over-16-bytes".into()]);
    svc.flush();
    assert!(file_exp.last_error().is_none(), "file exporter must clear last_error after recovery");
    log.info(vec!["healthy-post-recovery-16-bytes".into()]);
    svc.flush();

    std::fs::remove_file(&svc_log).expect("remove active log again");
    symlink(&sentinel, &svc_log).expect("swap symlink again");
    log.info(vec!["second-rotation-error".into()]);
    svc.flush();
    log.info(vec!["surface-second-outage".into()]);
    svc.flush();
    assert_eq!(observer.error_report_count(), 2, "second outage after recovery must emit a new logger error report");
    assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "untouched\n");
  }

  #[test]
  fn file_exporter_rejects_leaf_and_parent_directory_symlinks() {
    let dir = TempDirGuard::new("symlink-guard");
    let outside = TempDirGuard::new("symlink-outside");
    let real_target = outside.join("target.log");
    std::fs::write(&real_target, "untouched\n").unwrap();

    // 1. Leaf symlink to existing file is rejected without modifying target.
    let leaf_link = dir.join("app.log");
    symlink(&real_target, &leaf_link).unwrap();
    assert!(FileExporter::new(FileExporterConfig::new(&leaf_link)).is_err(), "leaf symlink must be rejected");
    assert_eq!(std::fs::read_to_string(&real_target).unwrap(), "untouched\n");

    // 2. Dangling leaf symlink is rejected without creating target.
    let dangling_target = outside.join("dangling.log");
    let dangling_link = dir.join("dangling.log");
    symlink(&dangling_target, &dangling_link).unwrap();
    assert!(FileExporter::new(FileExporterConfig::new(&dangling_link)).is_err(), "dangling leaf symlink must be rejected");
    assert!(!dangling_target.exists(), "dangling symlink target must not be created");

    // 3. Parent-directory symlink is rejected (both existing and nested missing subdir).
    let sym_parent = dir.join("sym_parent");
    symlink(outside.path(), &sym_parent).unwrap();
    assert!(FileExporter::new(FileExporterConfig::new(sym_parent.join("escape.log"))).is_err(), "parent-directory symlink must be rejected");
    assert!(!outside.join("escape.log").exists());
    assert!(FileExporter::new(FileExporterConfig::new(sym_parent.join("newsub").join("escape.log"))).is_err(), "nested creation beneath parent-directory symlink must be rejected");
    assert!(!outside.join("newsub").exists());
  }
}
