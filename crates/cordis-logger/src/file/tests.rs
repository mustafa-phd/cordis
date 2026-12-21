use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::exporter::{Exporter, ExporterConfig, OutputFormat};
use crate::file::{FileExporter, FileExporterConfig, RotationPolicy, UTC_DAY_MS};
use crate::service::LoggerService;
use crate::value::Message;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("cordis-logger-file-test-{label}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("temp dir should be created");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn list_archives(dir: &Path, base_name: &str) -> Vec<String> {
    let prefix = format!("{base_name}.");
    let mut names: Vec<String> = fs::read_dir(dir)
        .expect("dir readable")
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_str()?.to_string();
            name.starts_with(&prefix).then_some(name)
        })
        .collect();
    names.sort();
    names
}

#[test]
fn rotation_policy_parse_valid_and_invalid() {
    assert_eq!(RotationPolicy::parse("none").unwrap(), RotationPolicy::None);
    assert_eq!(RotationPolicy::parse("NONE").unwrap(), RotationPolicy::None);
    assert_eq!(
        RotationPolicy::parse("daily").unwrap(),
        RotationPolicy::Daily
    );
    assert_eq!(
        RotationPolicy::parse("size:100").unwrap(),
        RotationPolicy::Size(100)
    );
    assert_eq!(
        RotationPolicy::parse("size:64b").unwrap(),
        RotationPolicy::Size(64)
    );
    assert_eq!(
        RotationPolicy::parse("size:4kb").unwrap(),
        RotationPolicy::Size(4 * 1024)
    );
    assert_eq!(
        RotationPolicy::parse("size:10MB").unwrap(),
        RotationPolicy::Size(10 * 1024 * 1024)
    );
    assert_eq!(
        RotationPolicy::parse("size:1gb").unwrap(),
        RotationPolicy::Size(1024 * 1024 * 1024)
    );
    assert_eq!(
        RotationPolicy::parse("daily-or-size:5mb").unwrap(),
        RotationPolicy::DailyOrSize(5 * 1024 * 1024)
    );

    for invalid in [
        "",
        "weekly",
        "size:",
        "size:0",
        "size:0mb",
        "size:-5mb",
        "size:10tb",
        "size:abc",
        "daily-or-size:0kb",
        "daily-or-size:5pb",
    ] {
        assert!(
            RotationPolicy::parse(invalid).is_err(),
            "expected error for invalid policy {invalid:?}"
        );
    }
}

#[test]
fn pretty_mode_strips_ansi_sequences() {
    let dir = TempDir::new("ansi");
    let log_path = dir.path().join("app.log");

    let cfg = FileExporterConfig::new(&log_path)
        .with_exporter_config(ExporterConfig::new().with_colors(Some(3)))
        .with_format(OutputFormat::Pretty);
    let exporter = Arc::new(FileExporter::new(cfg).expect("file exporter should open"));

    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_000_000));
    service.clear_exporters();
    service.register_exporter(exporter);

    let logger = service.logger("app");
    logger.info(vec![
        "\u{001b}[31mred alert\u{001b}[0m \u{001b}]8;;https://example.com\u{0007}link\u{001b}]8;;\u{0007}"
            .into(),
    ]);
    service.flush();

    let contents = fs::read_to_string(&log_path).expect("log file readable");
    assert!(
        !contents.contains('\u{001b}'),
        "file output must not contain ANSI escapes: {contents:?}"
    );
    assert!(contents.contains("[I] app red alert link"));
}

#[test]
fn json_mode_writes_valid_ndjson() {
    let dir = TempDir::new("json");
    let log_path = dir.path().join("app.ndjson");

    let cfg = FileExporterConfig::new(&log_path).with_format(OutputFormat::Json);
    let exporter = Arc::new(FileExporter::new(cfg).expect("file exporter should open"));

    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_001_000));
    service.clear_exporters();
    service.register_exporter(exporter);

    let logger = service.logger("http").child([("req_id", "abc-123".into())]);
    logger.info(vec!["hello %s".into(), "world".into()]);
    logger.warn(vec!["slow request".into()]);
    service.flush();

    let contents = fs::read_to_string(&log_path).expect("ndjson file readable");
    let lines: Vec<&str> = contents.lines().collect();
    assert_eq!(lines.len(), 2);

    let first: serde_json::Value = serde_json::from_str(lines[0]).expect("line 0 valid json");
    assert_eq!(first["ts"], 1_700_000_001_000u64);
    assert_eq!(first["type"], "info");
    assert_eq!(first["name"], "http");
    assert_eq!(first["msg"], "hello world");
    assert_eq!(first["bindings"]["req_id"], "abc-123");

    let second: serde_json::Value = serde_json::from_str(lines[1]).expect("line 1 valid json");
    assert_eq!(second["type"], "warn");
    assert_eq!(second["msg"], "slow request");
}

#[test]
fn postcard_mode_writes_length_prefixed_decodable_frames() {
    let dir = TempDir::new("postcard");
    let log_path = dir.path().join("app.bin");

    let cfg = FileExporterConfig::new(&log_path).with_format(OutputFormat::Postcard);
    let exporter = Arc::new(FileExporter::new(cfg).expect("file exporter should open"));

    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_002_000));
    service.clear_exporters();
    service.register_exporter(exporter);

    let logger = service.logger("worker");
    logger.info(vec!["frame one".into()]);
    logger.error(vec!["frame two".into()]);
    service.flush();

    let raw = fs::read(&log_path).expect("postcard file readable");
    let mut offset = 0usize;
    let mut decoded = Vec::new();
    while offset < raw.len() {
        assert!(offset + 4 <= raw.len(), "truncated frame header");
        let len = u32::from_be_bytes(raw[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        assert!(offset + len <= raw.len(), "truncated frame body");
        let msg = Message::from_postcard(&raw[offset..offset + len])
            .expect("postcard frame should decode");
        decoded.push(msg);
        offset += len;
    }

    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded[0].name.as_ref(), "worker");
    assert_eq!(decoded[0].args, vec!["frame one".into()]);
    assert_eq!(decoded[1].name.as_ref(), "worker");
    assert_eq!(decoded[1].args, vec!["frame two".into()]);
}

#[test]
fn size_based_rotation_and_max_files_pruning() {
    let dir = TempDir::new("size-prune");
    let log_path = dir.path().join("app.log");

    // Each line is ~26 bytes; limit 40 bytes forces rotation after every ~1 line.
    let cfg = FileExporterConfig::new(&log_path)
        .with_format(OutputFormat::Pretty)
        .with_rotation(RotationPolicy::Size(40))
        .with_max_files(2);
    let exporter = Arc::new(FileExporter::new(cfg).expect("file exporter should open"));

    let service = LoggerService::with_clock(Arc::new(|| 1_704_067_200_000)); // 2024-01-01T00:00:00Z
    service.clear_exporters();
    service.register_exporter(exporter);

    let logger = service.logger("rot");
    for i in 0..6 {
        logger.info(vec![format!("payload-record-number-{i:02}").into()]);
    }
    service.flush();

    let archives = list_archives(dir.path(), "app.log");
    assert_eq!(
        archives.len(),
        2,
        "max_files(2) must retain at most 2 archives, found: {archives:?}"
    );
    // Active file must contain the latest record.
    let active = fs::read_to_string(&log_path).expect("active file readable");
    assert!(active.contains("payload-record-number-05"));
    // Oldest records were pruned; retained archives should be the newest two (000004, 000005).
    assert!(archives[0].starts_with("app.log.2024-01-01."));
    assert!(archives[1].starts_with("app.log.2024-01-01."));
    let newest_archive = fs::read_to_string(dir.path().join(&archives[1])).unwrap();
    assert!(newest_archive.contains("payload-record-number-04"));
}

#[test]
fn daily_utc_rotation_splits_across_utc_midnight() {
    let dir = TempDir::new("daily");
    let log_path = dir.path().join("daily.log");

    // 2024-01-01T23:59:59.000Z
    let day1_ts = 1_704_067_200_000u64 + UTC_DAY_MS - 1_000;
    // 2024-01-02T00:00:01.000Z
    let day2_ts = 1_704_067_200_000u64 + UTC_DAY_MS + 1_000;

    let clock_val = Arc::new(AtomicU64::new(day1_ts));
    let clock_clone = Arc::clone(&clock_val);

    let cfg = FileExporterConfig::new(&log_path)
        .with_format(OutputFormat::Pretty)
        .with_rotation(RotationPolicy::Daily);
    let exporter = Arc::new(FileExporter::new(cfg).expect("file exporter should open"));

    let service = LoggerService::with_clock(Arc::new(move || clock_clone.load(Ordering::SeqCst)));
    service.clear_exporters();
    service.register_exporter(exporter);

    let logger = service.logger("utc");
    logger.info(vec!["before midnight".into()]);
    service.flush();
    assert!(list_archives(dir.path(), "daily.log").is_empty());

    clock_val.store(day2_ts, Ordering::SeqCst);
    logger.info(vec!["after midnight".into()]);
    service.flush();

    let archives = list_archives(dir.path(), "daily.log");
    assert_eq!(archives.len(), 1);
    assert!(
        archives[0].starts_with("daily.log.2024-01-01."),
        "archive should carry previous UTC day: {:?}",
        archives[0]
    );
    let archived_content = fs::read_to_string(dir.path().join(&archives[0])).unwrap();
    assert!(archived_content.contains("before midnight"));

    let active_content = fs::read_to_string(&log_path).unwrap();
    assert!(active_content.contains("after midnight"));
    assert!(!active_content.contains("before midnight"));
}

#[test]
fn graceful_flush_on_drop_persists_queued_logs() {
    let dir = TempDir::new("drop-flush");
    let log_path = dir.path().join("shutdown.log");

    {
        let cfg = FileExporterConfig::new(&log_path).with_format(OutputFormat::Pretty);
        let exporter = Arc::new(FileExporter::new(cfg).expect("file exporter should open"));
        let service = LoggerService::with_clock(Arc::new(|| 1_700_000_003_000));
        service.clear_exporters();
        service.register_exporter(exporter);

        let logger = service.logger("lifecycle");
        logger.info(vec!["final shutdown message".into()]);
        // Intentionally do NOT call flush() — rely on Drop draining the background writer.
    }

    let contents = fs::read_to_string(&log_path).expect("log file readable after drop");
    assert!(contents.contains("final shutdown message"));
}

#[test]
fn rotation_io_error_reports_via_settlement_without_panicking() {
    let dir = TempDir::new("settlement-error");
    let sub_dir = dir.path().join("nested");
    let log_path = sub_dir.join("err.log");

    let cfg = FileExporterConfig::new(&log_path)
        .with_format(OutputFormat::Pretty)
        .with_rotation(RotationPolicy::Size(10));
    let exporter = Arc::new(FileExporter::new(cfg).expect("file exporter should open"));

    let rejected = Arc::new(AtomicU64::new(0));
    let rejected_clone = Arc::clone(&rejected);
    exporter.attach_settlement(
        Arc::new(|_| {}),
        Arc::new(move |sn, _err| {
            rejected_clone.store(sn, Ordering::SeqCst);
        }),
    );

    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_004_000));
    service.clear_exporters();
    // Write one record to exceed 10 bytes, then remove the directory so the next rotation fails.
    let msg1 = Message {
        sn: 1,
        ts: 1_700_000_004_000,
        name: Arc::from("err"),
        kind: crate::LoggerType::Info,
        level: 2,
        args: vec!["0123456789abcdef".into()],
        fiber: None,
        bindings: Default::default(),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };
    let _ = exporter.export(&msg1);
    exporter.flush();

    // Remove the nested directory so rotation reopen fails with ENOENT without panicking.
    fs::remove_dir_all(&sub_dir).expect("remove nested dir");

    let msg2 = Message {
        sn: 2,
        ts: 1_700_000_004_001,
        name: Arc::from("err"),
        kind: crate::LoggerType::Info,
        level: 2,
        args: vec!["triggers failing rotation".into()],
        fiber: None,
        bindings: Default::default(),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };
    let _ = exporter.export(&msg2);
    exporter.flush();

    assert_eq!(
        rejected.load(Ordering::SeqCst),
        2,
        "rotation I/O error must report through on_reject settlement callback"
    );
}
