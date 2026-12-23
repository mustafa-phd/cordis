use std::sync::Arc;

use cordis_logger::{Exporter, ExporterConfig, FileExporter, FileExporterConfig, LoggerLevel, LoggerType, OutputFormat, RotationPolicy};

use crate::common::{DAY_MS, TempDirGuard, decode_postcard_frames, list_rotated, make_message};

#[test]
fn file_exporter_writes_all_levels_immediately_before_flush_or_drop() {
  let dir = TempDirGuard::new("file-immediate");

  // Pretty format: every single record across all 5 levels is readable immediately before flush/drop.
  let pretty_path = dir.join("immediate.log");
  let pretty_exp =
    FileExporter::new(FileExporterConfig::new(&pretty_path).with_exporter_config(ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()).with_format(OutputFormat::Pretty)))
      .expect("create pretty file exporter");

  let cases = [
    (1, LoggerType::Error, "file-err-immediate"),
    (2, LoggerType::Warn, "file-warn-immediate"),
    (3, LoggerType::Info, "file-info-immediate"),
    (4, LoggerType::Debug, "file-debug-immediate"),
    (5, LoggerType::Trace, "file-trace-immediate"),
  ];
  for (sn, kind, token) in cases {
    pretty_exp.export(&make_message(sn, 1_700_000_000_000 + sn, "app", kind, token)).expect("export record");
    let content = std::fs::read_to_string(&pretty_path).expect("read log file before flush/drop");
    assert!(content.contains(token), "{kind:?} record {token} must be immediately visible in log file before flush or drop");
  }
  drop(pretty_exp);

  // JSON format (when enabled): Info/Debug/Trace records are immediately readable before flush/drop.
  #[cfg(feature = "json")]
  {
    let json_path = dir.join("immediate.jsonl");
    let json_exp = FileExporter::new(FileExporterConfig::new(&json_path).with_exporter_config(ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()).with_format(OutputFormat::Json)))
      .expect("create json file exporter");
    for (sn, kind, token) in cases {
      json_exp.export(&make_message(sn, 1_700_000_000_000 + sn, "app", kind, token)).expect("export json record");
      let content = std::fs::read_to_string(&json_path).expect("read json log before flush/drop");
      assert!(content.contains(token), "json {kind:?} record {token} must be immediately visible before flush or drop");
    }
    drop(json_exp);
  }

  // Postcard format: single Info record is immediately readable as a complete frame before flush/drop.
  let pc_path = dir.join("immediate.bin");
  let pc_exp = FileExporter::new(FileExporterConfig::new(&pc_path).with_exporter_config(ExporterConfig::new().with_default_level(LoggerLevel::Trace.as_u8()).with_format(OutputFormat::Postcard)))
    .expect("create postcard file exporter");
  let info_msg = make_message(42, 1_700_000_000_042, "app", LoggerType::Info, "postcard-immediate");
  pc_exp.export(&info_msg).expect("export postcard record");
  let frames = decode_postcard_frames(&std::fs::read(&pc_path).expect("read postcard log before flush/drop"));
  assert_eq!(frames, vec![info_msg]);
  drop(pc_exp);
}

#[test]
fn file_exporter_writes_pretty_json_and_postcard_synchronously() {
  let dir = TempDirGuard::new("file-formats");

  // Pretty format
  let pretty_path = dir.join("pretty.log");
  let pretty_exp = FileExporter::new(FileExporterConfig::new(&pretty_path).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Pretty))).expect("create pretty exporter");
  pretty_exp.export(&make_message(1, 1_700_000_000_001, "app", LoggerType::Info, "hello-pretty")).expect("write pretty");
  pretty_exp.flush();
  assert!(std::fs::read_to_string(&pretty_path).expect("read pretty").contains("hello-pretty"));

  // JSON format (when enabled)
  #[cfg(feature = "json")]
  {
    let json_path = dir.join("app.jsonl");
    let json_exp = FileExporter::new(FileExporterConfig::new(&json_path).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json))).expect("create json exporter");
    for i in 0..5u64 {
      json_exp.export(&make_message(i + 1, 1_700_000_000_000 + i, "app", LoggerType::Info, &format!("line-{i}-payload"))).expect("write json log");
    }
    json_exp.flush();
    let content = std::fs::read_to_string(&json_path).expect("read json log");
    assert_eq!(content.lines().count(), 5);
    assert!(content.contains("line-4-payload"));
  }

  // Length-prefixed Postcard binary framing
  let postcard_path = dir.join("events.bin");
  let pc_exp = FileExporter::new(FileExporterConfig::new(&postcard_path).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Postcard))).expect("create postcard file exporter");
  let first = make_message(1, 1_700_000_000_000, "app", LoggerType::Info, "bin-0");
  let second = make_message(2, 1_700_000_000_001, "app", LoggerType::Warn, "bin-1");
  pc_exp.export(&first).expect("write bin 0");
  pc_exp.export(&second).expect("write bin 1");
  pc_exp.flush();

  let frames = decode_postcard_frames(&std::fs::read(&postcard_path).expect("read postcard log"));
  assert_eq!(frames, vec![first, second]);
}

#[test]
fn concurrent_file_exporter_writes_are_consistent() {
  let dir = TempDirGuard::new("concurrent-file");
  let log_path = dir.join("concurrent.log");
  let cfg = FileExporterConfig::new(&log_path).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Pretty));
  let exporter = Arc::new(FileExporter::new(cfg).expect("create file exporter"));

  let handles: Vec<_> = (0..4u64)
    .map(|t| {
      let exp = Arc::clone(&exporter);
      std::thread::spawn(move || {
        for i in 0..25u64 {
          exp.export(&make_message(t * 100 + i + 1, 1_700_000_000_000 + i, "worker", LoggerType::Info, &format!("thread-{t}-msg-{i}"))).expect("concurrent export");
        }
      })
    })
    .collect();
  for h in handles {
    h.join().unwrap();
  }
  exporter.flush();

  let content = std::fs::read_to_string(&log_path).expect("read active log");
  assert_eq!(content.lines().count(), 100);
}

#[cfg(unix)]
mod unix_nofollow {
  use std::os::unix::fs::symlink;

  use cordis_logger::{FileExporter, FileExporterConfig};

  use crate::common::TempDirGuard;

  #[test]
  fn file_exporter_rejects_leaf_and_parent_directory_symlinks() {
    let dir = TempDirGuard::new("symlink-guard");
    let outside = TempDirGuard::new("symlink-outside");

    // 1. Leaf symlink to existing file is rejected without modifying target.
    let real_target = outside.join("target.log");
    std::fs::write(&real_target, "original\n").unwrap();
    let leaf_link = dir.join("leaf.log");
    symlink(&real_target, &leaf_link).unwrap();
    assert!(FileExporter::new(FileExporterConfig::new(&leaf_link)).is_err(), "leaf symlink must be rejected");
    assert_eq!(std::fs::read_to_string(&real_target).unwrap(), "original\n");

    // 2. Dangling leaf symlink is rejected without creating target.
    let dangling_target = outside.join("never-created.log");
    let dangling_link = dir.join("dangling.log");
    symlink(&dangling_target, &dangling_link).unwrap();
    assert!(FileExporter::new(FileExporterConfig::new(&dangling_link)).is_err(), "dangling leaf symlink must be rejected");
    assert!(!dangling_target.exists(), "dangling symlink target must not be created");

    // 3. Parent-directory symlink is rejected (both existing and nested missing subdir).
    let sym_parent = dir.join("symdir");
    symlink(outside.path(), &sym_parent).unwrap();
    assert!(FileExporter::new(FileExporterConfig::new(sym_parent.join("escape.log"))).is_err(), "parent-directory symlink must be rejected");
    assert!(!outside.join("escape.log").exists());
    assert!(FileExporter::new(FileExporterConfig::new(sym_parent.join("newsub").join("escape.log"))).is_err(), "nested creation beneath parent-directory symlink must be rejected");
    assert!(!outside.join("newsub").exists());
  }

  #[test]
  fn file_exporter_rejects_symlinks_during_rotation_and_reopen() {
    use cordis_logger::{Exporter, LoggerType, RotationPolicy};

    use crate::common::{list_rotated, make_message};

    let dir = TempDirGuard::new("symlink-rotate");
    let outside = TempDirGuard::new("symlink-rotate-outside");

    // 1. Replacing active log path with a symlink before a size-triggered rotation must fail without touching target.
    let active = dir.join("app.log");
    let outside_target = outside.join("victim.log");
    std::fs::write(&outside_target, "do-not-touch\n").unwrap();
    let exp = FileExporter::new(FileExporterConfig::new(&active).with_rotation(RotationPolicy::Size(64))).expect("create rotating exporter");
    exp.export(&make_message(1, 1_700_000_000_000, "app", LoggerType::Info, "first-record-payload-padding-000000")).expect("first write");

    std::fs::remove_file(&active).unwrap();
    symlink(&outside_target, &active).unwrap();

    let err = exp.export(&make_message(2, 1_700_000_000_001, "app", LoggerType::Info, "trigger-rotation-payload-padding-111111"));
    assert!(err.is_err(), "rotation must reject active path replaced by symlink");
    assert!(exp.last_error().is_some());
    assert_eq!(std::fs::read_to_string(&outside_target).unwrap(), "do-not-touch\n");

    // Subsequent write while symlink remains must still be rejected on reopen.
    let err2 = exp.export(&make_message(3, 1_700_000_000_002, "app", LoggerType::Info, "still-symlinked"));
    assert!(err2.is_err(), "reopen must continue rejecting symlinked active path");
    assert_eq!(std::fs::read_to_string(&outside_target).unwrap(), "do-not-touch\n");

    // Removing the symlink allows clean recovery on the next write.
    std::fs::remove_file(&active).unwrap();
    exp.export(&make_message(4, 1_700_000_000_003, "app", LoggerType::Info, "recovered-after-unlink")).expect("recover after symlink removed");
    assert!(std::fs::read_to_string(&active).unwrap().contains("recovered-after-unlink"));

    // 2. Pre-planted dangling symlink at the first archive slot (.000001) must be skipped, not overwritten.
    let dir2 = TempDirGuard::new("symlink-archive-slot");
    let active2 = dir2.join("svc.log");
    let dangling_target = outside.join("never-create-archive.log");
    // 1_700_000_000_000 ms == 2023-11-14 UTC
    let planted_slot = dir2.join("svc.log.2023-11-14.000001");
    symlink(&dangling_target, &planted_slot).unwrap();

    let exp2 = FileExporter::new(FileExporterConfig::new(&active2).with_rotation(RotationPolicy::Size(40))).expect("create exporter");
    exp2.export(&make_message(1, 1_700_000_000_000, "svc", LoggerType::Info, "aaaaaaaaaaaaaaaaaaaaaaaaaaaa")).expect("write 1");
    exp2.export(&make_message(2, 1_700_000_000_001, "svc", LoggerType::Info, "bbbbbbbbbbbbbbbbbbbbbbbbbbbb")).expect("write 2 triggers rotation");
    exp2.flush();

    assert!(!dangling_target.exists(), "dangling archive symlink target must never be created");
    assert!(std::fs::symlink_metadata(&planted_slot).unwrap().file_type().is_symlink(), "planted symlink must remain untouched");
    let archives = list_rotated(dir2.path(), "svc.log.");
    assert!(archives.iter().any(|n| n == "svc.log.2023-11-14.000002"), "rotation must advance past existing symlinked slot: {archives:?}");
  }
}

#[test]
fn rotation_policy_parsing_and_formatting() {
  assert_eq!("none".parse::<RotationPolicy>(), Ok(RotationPolicy::None));
  assert_eq!("  NONE  ".parse::<RotationPolicy>(), Ok(RotationPolicy::None));
  assert_eq!("daily".parse::<RotationPolicy>(), Ok(RotationPolicy::Daily));
  assert_eq!("DAILY".parse::<RotationPolicy>(), Ok(RotationPolicy::Daily));
  assert_eq!("size:512".parse::<RotationPolicy>(), Ok(RotationPolicy::Size(512)));
  assert_eq!("size:512b".parse::<RotationPolicy>(), Ok(RotationPolicy::Size(512)));
  assert_eq!("size:10kb".parse::<RotationPolicy>(), Ok(RotationPolicy::Size(10 * 1024)));
  assert_eq!("SIZE:5 MB".parse::<RotationPolicy>(), Ok(RotationPolicy::Size(5 * 1024 * 1024)));
  assert_eq!("size:2gb".parse::<RotationPolicy>(), Ok(RotationPolicy::Size(2 * 1024 * 1024 * 1024)));
  assert_eq!("daily-or-size:64".parse::<RotationPolicy>(), Ok(RotationPolicy::DailyOrSize(64)));
  assert_eq!("DAILY-OR-SIZE:10MB".parse::<RotationPolicy>(), Ok(RotationPolicy::DailyOrSize(10 * 1024 * 1024)));

  for policy in [
    RotationPolicy::None,
    RotationPolicy::Daily,
    RotationPolicy::Size(777),
    RotationPolicy::Size(4 * 1024),
    RotationPolicy::Size(10 * 1024 * 1024),
    RotationPolicy::Size(2 * 1024 * 1024 * 1024),
    RotationPolicy::DailyOrSize(50 * 1024 * 1024),
  ] {
    let rendered = policy.to_string();
    assert_eq!(rendered.parse::<RotationPolicy>(), Ok(policy), "round-trip failed for {rendered}");
  }

  for invalid in [
    "", "   ", "hourly", "weekly", "size:", "size:0", "size:0b", "size:0kb", "size:0mb", "daily-or-size:0", "daily-or-size:0gb", "size:-10mb", "size:+10mb", "size:abc", "size:10tb",
    "size:10mb extra", "size:18446744073709551615kb", "size:18446744073709551616b", "daily-or-size:20000000000gb", "size:10µb", "unknown:10mb",
  ] {
    assert!(invalid.parse::<RotationPolicy>().is_err(), "expected invalid rotation policy: {invalid:?}");
  }
}

#[test]
fn file_exporter_rejects_zero_size_and_zero_max_files() {
  let dir = TempDirGuard::new("invalid-rotation-cfg");
  assert!(FileExporter::new(FileExporterConfig::new(dir.join("a.log")).with_rotation(RotationPolicy::Size(0))).is_err());
  assert!(FileExporter::new(FileExporterConfig::new(dir.join("b.log")).with_rotation(RotationPolicy::DailyOrSize(0))).is_err());
  assert!(FileExporter::new(FileExporterConfig::new(dir.join("c.log")).with_max_files(Some(0))).is_err());
}

#[test]
fn file_exporter_size_rotation_preserves_pretty_json_and_postcard_records() {
  let dir = TempDirGuard::new("size-rotation");
  let base_ts = 1_700_000_000_000u64; // 2023-11-14 UTC

  // Pretty format with small threshold causing multiple same-second rotations.
  let pretty_path = dir.join("pretty.log");
  let pretty_exp = FileExporter::new(FileExporterConfig::new(&pretty_path).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Pretty)).with_rotation(RotationPolicy::Size(60)))
    .expect("create pretty rotating exporter");
  for i in 1..=8u64 {
    pretty_exp.export(&make_message(i, base_ts, "app", LoggerType::Info, &format!("pretty-payload-{i:02}-xxxxxxxxxx"))).expect("export pretty");
  }
  pretty_exp.flush();

  let archives = list_rotated(dir.path(), "pretty.log.");
  assert!(archives.len() >= 3, "expected multiple rotated archives, got {archives:?}");
  let mut all_pretty = String::new();
  for name in &archives {
    assert!(name.starts_with("pretty.log.2023-11-14."), "unexpected archive name: {name}");
    all_pretty.push_str(&std::fs::read_to_string(dir.join(name)).unwrap());
  }
  all_pretty.push_str(&std::fs::read_to_string(&pretty_path).unwrap());
  for i in 1..=8u64 {
    assert!(all_pretty.contains(&format!("pretty-payload-{i:02}-xxxxxxxxxx")), "missing pretty record {i}");
  }

  // JSON format (when enabled).
  #[cfg(feature = "json")]
  {
    let json_path = dir.join("app.jsonl");
    let json_exp = FileExporter::new(FileExporterConfig::new(&json_path).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Json)).with_rotation(RotationPolicy::Size(140)))
      .expect("create json rotating exporter");
    for i in 1..=6u64 {
      json_exp.export(&make_message(i, base_ts, "app", LoggerType::Info, &format!("json-rec-{i}-padding-1234567890"))).expect("export json");
    }
    json_exp.flush();

    let json_archives = list_rotated(dir.path(), "app.jsonl.");
    assert!(!json_archives.is_empty(), "expected rotated json archives");
    let mut sns = Vec::new();
    for name in json_archives.iter().map(|n| dir.join(n)).chain(std::iter::once(json_path.clone())) {
      for line in std::fs::read_to_string(&name).unwrap().lines() {
        let v: serde_json::Value = serde_json::from_str(line).expect("each rotated JSON line must be valid JSON");
        sns.push(v["sn"].as_u64().unwrap());
      }
    }
    assert_eq!(sns, vec![1, 2, 3, 4, 5, 6]);
  }

  // Postcard format: every rotated archive and active file must decode cleanly as complete frames.
  let pc_path = dir.join("events.bin");
  let pc_exp = FileExporter::new(FileExporterConfig::new(&pc_path).with_exporter_config(ExporterConfig::new().with_format(OutputFormat::Postcard)).with_rotation(RotationPolicy::Size(70)))
    .expect("create postcard rotating exporter");
  let expected: Vec<_> = (1..=6u64).map(|i| make_message(i, base_ts + i, "app", LoggerType::Warn, &format!("pc-frame-{i}-zzzzzzzzzzzz"))).collect();
  for m in &expected {
    pc_exp.export(m).expect("export postcard");
  }
  pc_exp.flush();

  let pc_archives = list_rotated(dir.path(), "events.bin.");
  assert!(!pc_archives.is_empty(), "expected rotated postcard archives");
  let mut decoded = Vec::new();
  for path in pc_archives.iter().map(|n| dir.join(n)).chain(std::iter::once(pc_path.clone())) {
    decoded.extend(decode_postcard_frames(&std::fs::read(&path).unwrap()));
  }
  assert_eq!(decoded, expected);
}

#[test]
fn file_exporter_seeds_existing_file_size_on_startup() {
  let dir = TempDirGuard::new("seed-size");
  let log_path = dir.join("seeded.log");
  std::fs::write(&log_path, "existing-log-line-before-restart-0123456789\n").unwrap();

  let exp = FileExporter::new(FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(50))).expect("open existing file with size rotation");
  exp.export(&make_message(1, 1_700_000_000_000, "app", LoggerType::Info, "after-restart")).expect("export triggers immediate rotation");
  exp.flush();

  let archives = list_rotated(dir.path(), "seeded.log.");
  assert_eq!(archives.len(), 1, "existing file must rotate on first write exceeding limit: {archives:?}");
  assert_eq!(std::fs::read_to_string(dir.join(&archives[0])).unwrap(), "existing-log-line-before-restart-0123456789\n");
  assert!(std::fs::read_to_string(&log_path).unwrap().contains("after-restart"));
}

#[test]
fn file_exporter_daily_utc_rollover_and_out_of_order_timestamps() {
  let dir = TempDirGuard::new("daily-rollover");
  let log_path = dir.join("daily.log");
  let exp = FileExporter::new(FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Daily)).expect("create daily exporter");

  let day0 = 1_700_000_000_000u64; // 2023-11-14 UTC
  let day1 = day0 + DAY_MS; // 2023-11-15 UTC
  let day2 = day0 + 2 * DAY_MS; // 2023-11-16 UTC

  exp.export(&make_message(1, day0, "svc", LoggerType::Info, "day0-a")).unwrap();
  exp.export(&make_message(2, day0 + 5_000, "svc", LoggerType::Info, "day0-b")).unwrap();
  assert!(list_rotated(dir.path(), "daily.log.").is_empty(), "same UTC day must not rotate");

  exp.export(&make_message(3, day1, "svc", LoggerType::Info, "day1-a")).unwrap();
  // Slightly earlier out-of-order timestamp from day0 must not trigger a second spurious rotation.
  exp.export(&make_message(4, day0 + 10_000, "svc", LoggerType::Info, "late-day0")).unwrap();
  exp.export(&make_message(5, day2, "svc", LoggerType::Info, "day2-a")).unwrap();
  exp.flush();

  let archives = list_rotated(dir.path(), "daily.log.");
  assert_eq!(archives, vec!["daily.log.2023-11-14.000001", "daily.log.2023-11-15.000001"]);
  let a0 = std::fs::read_to_string(dir.join(&archives[0])).unwrap();
  assert!(a0.contains("day0-a") && a0.contains("day0-b"));
  let a1 = std::fs::read_to_string(dir.join(&archives[1])).unwrap();
  assert!(a1.contains("day1-a") && a1.contains("late-day0"));
  assert!(std::fs::read_to_string(&log_path).unwrap().contains("day2-a"));
}

#[test]
fn file_exporter_daily_or_size_triggers_on_either_boundary() {
  let dir = TempDirGuard::new("daily-or-size");
  let log_path = dir.join("combo.log");
  let exp = FileExporter::new(FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::DailyOrSize(60))).expect("create daily-or-size exporter");

  let day0 = 1_700_000_000_000u64; // 2023-11-14 UTC
  let day1 = day0 + DAY_MS; // 2023-11-15 UTC

  // Trigger size rotation within day0.
  exp.export(&make_message(1, day0, "svc", LoggerType::Info, "size-burst-1-aaaaaaaaaaaaaaaaaaaaaa")).unwrap();
  exp.export(&make_message(2, day0 + 1, "svc", LoggerType::Info, "size-burst-2-bbbbbbbbbbbbbbbbbbbbbb")).unwrap();
  assert_eq!(list_rotated(dir.path(), "combo.log."), vec!["combo.log.2023-11-14.000001"]);

  // Now trigger daily rotation on day1 even though active file is below the 60-byte threshold.
  exp.export(&make_message(3, day1, "svc", LoggerType::Info, "day1-small")).unwrap();
  exp.flush();

  let archives = list_rotated(dir.path(), "combo.log.");
  assert_eq!(archives, vec!["combo.log.2023-11-14.000001", "combo.log.2023-11-14.000002"]);
  assert!(std::fs::read_to_string(&log_path).unwrap().contains("day1-small"));
}

#[test]
fn file_exporter_prunes_oldest_archives_respecting_max_files_and_unrelated_files() {
  let dir = TempDirGuard::new("max-files-prune");
  let log_path = dir.join("app.log");
  let unrelated_prefix = dir.join("app.log.keep");
  let unrelated_other = dir.join("other.log");
  std::fs::write(&unrelated_prefix, "keep-me\n").unwrap();
  std::fs::write(&unrelated_other, "keep-other\n").unwrap();

  let exp = FileExporter::new(FileExporterConfig::new(&log_path).with_rotation(RotationPolicy::Size(45)).with_max_files(Some(3))).expect("create pruned rotating exporter");
  let base_ts = 1_700_000_000_000u64;
  for i in 1..=8u64 {
    exp.export(&make_message(i, base_ts + i, "svc", LoggerType::Info, &format!("prune-msg-{i:02}-padding-xxxxxxxx"))).expect("export pruned");
  }
  exp.flush();

  let archives: Vec<String> = list_rotated(dir.path(), "app.log.").into_iter().filter(|n| n != "app.log.keep").collect();
  assert_eq!(archives.len(), 3, "must retain at most max_files=3 archives: {archives:?}");
  // Oldest archives (.000001..000004) must have been pruned, retaining the 3 newest (.000005..000007).
  assert_eq!(archives, vec!["app.log.2023-11-14.000005", "app.log.2023-11-14.000006", "app.log.2023-11-14.000007"]);
  assert!(std::fs::read_to_string(dir.join(&archives[0])).unwrap().contains("prune-msg-05"));
  assert!(std::fs::read_to_string(dir.join(&archives[2])).unwrap().contains("prune-msg-07"));
  assert!(std::fs::read_to_string(&log_path).unwrap().contains("prune-msg-08"));

  // Unrelated files must remain completely untouched.
  assert_eq!(std::fs::read_to_string(&unrelated_prefix).unwrap(), "keep-me\n");
  assert_eq!(std::fs::read_to_string(&unrelated_other).unwrap(), "keep-other\n");
}
