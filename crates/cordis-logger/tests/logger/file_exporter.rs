use std::sync::Arc;

use cordis_logger::{Exporter, ExporterConfig, FileExporter, FileExporterConfig, LoggerLevel, LoggerType, OutputFormat};

use crate::common::{TempDirGuard, decode_postcard_frames, make_message};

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
}
