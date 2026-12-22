use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use sonic_rs::JsonValueTrait;

use cordis_logger::__internal::{
    BackgroundFileWriter, NEXT_WRITER_ID, RotatingFileSink, SCRATCH_MAX_CAPACITY,
    THREAD_SENDER_CACHE_LIMIT, acquire_byte_buffer, acquire_format_buffer,
};
use cordis_logger::{
    ExportOutcome, Exporter, ExporterConfig, FileExporter, FileExporterConfig, LogValue,
    LoggerService, LoggerType, Message, OutputFormat, RedactConfig, RotationPolicy, redact_message,
};

const UTC_DAY_MS: u64 = 86_400_000;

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

    let first: sonic_rs::Value = sonic_rs::from_str(lines[0]).expect("line 0 valid json");
    assert_eq!(first["ts"], 1_700_000_001_000u64);
    assert_eq!(first["type"], "info");
    assert_eq!(first["name"], "http");
    assert_eq!(first["msg"], "hello world");
    assert_eq!(first["bindings"]["req_id"], "abc-123");

    let second: sonic_rs::Value = sonic_rs::from_str(lines[1]).expect("line 1 valid json");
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
        kind: LoggerType::Info,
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
        kind: LoggerType::Info,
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

#[test]
fn multithreaded_file_export_and_clean_shutdown_with_cached_senders() {
    use std::sync::Barrier;

    let dir = TempDir::new("mt-shutdown");
    let log_path = dir.path().join("mt.ndjson");

    let cfg = FileExporterConfig::new(&log_path)
        .with_format(OutputFormat::Json)
        .with_channel_capacity(1024);
    let exporter = Arc::new(FileExporter::new(cfg).expect("file exporter should open"));

    let threads = 4usize;
    let per_thread = 100usize;
    let done_enqueue = Arc::new(Barrier::new(threads + 1));
    let allow_exit = Arc::new(Barrier::new(threads + 1));

    let mut handles = Vec::with_capacity(threads);
    for tid in 0..threads {
        let exp = Arc::clone(&exporter);
        let b1 = Arc::clone(&done_enqueue);
        let b2 = Arc::clone(&allow_exit);
        handles.push(std::thread::spawn(move || {
            for i in 0..per_thread {
                let msg = Message {
                    sn: (tid * per_thread + i + 1) as u64,
                    ts: 1_700_000_010_000 + i as u64,
                    name: Arc::from(format!("t{tid}")),
                    kind: LoggerType::Info,
                    level: 2,
                    args: vec![format!("t{tid}-{i}").into()],
                    fiber: None,
                    bindings: Default::default(),
                    trace_id: None,
                    span_id: None,
                    trace_flags: None,
                };
                assert_eq!(exp.export_pre_redacted(&msg), ExportOutcome::Delivered);
            }
            // Keep producer threads alive (holding TLS FILE_SENDER_CACHE entries) across shutdown.
            b1.wait();
            b2.wait();
        }));
    }

    done_enqueue.wait();
    exporter.flush();
    exporter.shutdown_and_join();
    allow_exit.wait();
    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(exporter.dropped_count(), 0);
    let contents = fs::read_to_string(&log_path).expect("ndjson file readable");
    let lines: Vec<&str> = contents.lines().collect();
    assert_eq!(lines.len(), threads * per_thread);

    for tid in 0..threads {
        let expected_name = format!("t{tid}");
        let prefix = format!("t{tid}-");
        let seq: Vec<usize> = lines
            .iter()
            .filter_map(|line| {
                let v: sonic_rs::Value = sonic_rs::from_str(line).ok()?;
                if v["name"].as_str()? != expected_name {
                    return None;
                }
                v["msg"]
                    .as_str()?
                    .strip_prefix(&prefix)?
                    .parse::<usize>()
                    .ok()
            })
            .collect();
        assert_eq!(seq, (0..per_thread).collect::<Vec<_>>());
    }

    // Enqueue after shutdown must fail cleanly, release pooled buffer, and increment dropped count.
    let post_shutdown = Message {
        sn: 9999,
        ts: 1_700_000_020_000,
        name: Arc::from("after"),
        kind: LoggerType::Info,
        level: 2,
        args: vec!["dropped".into()],
        fiber: None,
        bindings: Default::default(),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };
    assert!(matches!(
        exporter.export_pre_redacted(&post_shutdown),
        ExportOutcome::Failed(_)
    ));
    assert_eq!(exporter.dropped_count(), 1);
}

#[test]
fn postcard_in_place_framing_is_byte_identical_to_to_postcard() {
    use std::collections::BTreeMap;

    let dir = TempDir::new("postcard-identical");
    let log_path = dir.path().join("frames.bin");

    let redact = RedactConfig::new(["token"]);
    let cfg = FileExporterConfig::new(&log_path).with_exporter_config(
        ExporterConfig::new()
            .with_format(OutputFormat::Postcard)
            .with_redact(redact.clone()),
    );
    let exporter = FileExporter::new(cfg).expect("file exporter should open");

    let mut bindings = BTreeMap::new();
    bindings.insert("token".to_string(), LogValue::String("super-secret".into()));
    bindings.insert("req_id".to_string(), LogValue::Int(42));

    let messages = vec![
        Message {
            sn: 1,
            ts: 1_700_000_030_000,
            name: Arc::from("rpc"),
            kind: LoggerType::Info,
            level: 2,
            args: vec!["first payload".into(), LogValue::Bool(true)],
            fiber: Some("fiber-a".to_string()),
            bindings: Arc::new(bindings),
            trace_id: Some("0123456789abcdef0123456789abcdef".to_string()),
            span_id: Some("0123456789abcdef".to_string()),
            trace_flags: Some(1),
        },
        Message {
            sn: 2,
            ts: 1_700_000_030_001,
            name: Arc::from("rpc"),
            kind: LoggerType::Error,
            level: 1,
            args: vec!["second payload".into()],
            fiber: None,
            bindings: Default::default(),
            trace_id: None,
            span_id: None,
            trace_flags: None,
        },
    ];

    let mut expected_bytes = Vec::new();
    for msg in &messages {
        assert_eq!(exporter.export(msg), ExportOutcome::Delivered);
        let redacted = redact_message(msg, &redact);
        let payload = redacted.to_postcard().expect("reference to_postcard");
        let len_u32 = u32::try_from(payload.len()).expect("fits in u32");
        expected_bytes.extend_from_slice(&len_u32.to_be_bytes());
        expected_bytes.extend_from_slice(&payload);
    }
    exporter.flush();

    let actual_bytes = fs::read(&log_path).expect("postcard file readable");
    assert_eq!(
        actual_bytes, expected_bytes,
        "in-place Postcard framing must be byte-identical to length-prefixed Message::to_postcard"
    );

    // Verify all frames decode cleanly back into the redacted messages.
    let mut offset = 0usize;
    let mut decoded = Vec::new();
    while offset < actual_bytes.len() {
        let len = u32::from_be_bytes(actual_bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        decoded.push(
            Message::from_postcard(&actual_bytes[offset..offset + len])
                .expect("frame should decode"),
        );
        offset += len;
    }
    assert_eq!(decoded.len(), 2);
    assert_eq!(
        decoded[0].bindings.get("token"),
        Some(&LogValue::String("[Redacted]".to_string()))
    );
    assert_eq!(decoded[0].bindings.get("req_id"), Some(&LogValue::Int(42)));
    assert_eq!(
        decoded[0].trace_id.as_deref(),
        Some("0123456789abcdef0123456789abcdef")
    );
    assert_eq!(decoded[1].args, vec!["second payload".into()]);
}

#[test]
fn file_exporter_recycles_buffers_with_bounded_capacity() {
    use std::collections::HashSet;

    let dir = TempDir::new("recycle-bounded");
    let json_path = dir.path().join("recycle.ndjson");
    let postcard_path = dir.path().join("recycle.bin");

    let json_exporter =
        FileExporter::new(FileExporterConfig::new(&json_path).with_format(OutputFormat::Json))
            .expect("json file exporter should open");
    let postcard_exporter = FileExporter::new(
        FileExporterConfig::new(&postcard_path).with_format(OutputFormat::Postcard),
    )
    .expect("postcard file exporter should open");

    let msg = Message {
        sn: 1,
        ts: 1_700_000_040_000,
        name: Arc::from("pool"),
        kind: LoggerType::Info,
        level: 2,
        args: vec!["steady-state recycled record".into()],
        fiber: None,
        bindings: Default::default(),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };

    // Warm up TLS sender cache and recycler registration for both writers.
    for _ in 0..4 {
        assert_eq!(
            json_exporter.export_pre_redacted(&msg),
            ExportOutcome::Delivered
        );
        json_exporter.flush();
        assert_eq!(
            postcard_exporter.export_pre_redacted(&msg),
            ExportOutcome::Delivered
        );
        postcard_exporter.flush();
    }

    // Steady-state JSON buffer pointer reuse across cycles.
    let mut seen_ptrs = HashSet::new();
    let mut reuse_hits = 0usize;
    for _ in 0..32 {
        let (mut buf, recycler_id) = acquire_format_buffer();
        assert_ne!(recycler_id, 0);
        if !seen_ptrs.insert(buf.as_ptr() as usize) {
            reuse_hits += 1;
        }
        json_exporter.render_pre_redacted_into(&msg, &mut buf);
        buf.push('\n');
        assert_eq!(
            json_exporter.enqueue_raw(buf.into_bytes(), msg.ts, msg.sn, false, recycler_id),
            ExportOutcome::Delivered
        );
        json_exporter.flush();
    }
    assert!(
        reuse_hits >= 28,
        "expected steady-state JSON buffer reuse, got {reuse_hits} hits across {} unique pointers",
        seen_ptrs.len()
    );

    // Steady-state Postcard buffer pointer reuse across cycles.
    let mut postcard_ptrs = HashSet::new();
    let mut postcard_hits = 0usize;
    for _ in 0..32 {
        let (mut buf, recycler_id) = acquire_byte_buffer();
        assert_ne!(recycler_id, 0);
        if !postcard_ptrs.insert(buf.as_ptr() as usize) {
            postcard_hits += 1;
        }
        buf.extend_from_slice(&[0u8; 4]);
        let mut frame = postcard::to_extend(&msg, buf).expect("postcard encode");
        let len = u32::try_from(frame.len() - 4).expect("fits u32");
        frame[..4].copy_from_slice(&len.to_be_bytes());
        assert_eq!(
            postcard_exporter.enqueue_raw(frame, msg.ts, msg.sn, false, recycler_id),
            ExportOutcome::Delivered
        );
        postcard_exporter.flush();
    }
    assert!(
        postcard_hits >= 28,
        "expected steady-state Postcard buffer reuse, got {postcard_hits} hits across {} unique pointers",
        postcard_ptrs.len()
    );

    // Oversized record must be shrunk to <= SCRATCH_MAX_CAPACITY when returned to the pool.
    let huge_msg = Message {
        sn: 2,
        ts: 1_700_000_040_001,
        name: Arc::from("pool"),
        kind: LoggerType::Info,
        level: 2,
        args: vec!["x".repeat(SCRATCH_MAX_CAPACITY * 2).into()],
        fiber: None,
        bindings: Default::default(),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };
    assert_eq!(
        postcard_exporter.export_pre_redacted(&huge_msg),
        ExportOutcome::Delivered
    );
    postcard_exporter.flush();

    // Drain returned buffers from the pool and verify none exceed SCRATCH_MAX_CAPACITY.
    for _ in 0..8 {
        let (buf, _) = acquire_byte_buffer();
        assert!(
            buf.capacity() <= SCRATCH_MAX_CAPACITY,
            "recycled buffer capacity {} exceeded SCRATCH_MAX_CAPACITY {}",
            buf.capacity(),
            SCRATCH_MAX_CAPACITY
        );
    }
}

#[test]
fn repeated_tls_cache_misses_across_many_file_writers_drain_pending_recyclers() {
    let dir = std::env::temp_dir().join(format!(
        "cordis-logger-file-writer-cache-miss-{}",
        NEXT_WRITER_ID.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");

    let writer_count = THREAD_SENDER_CACHE_LIMIT + 4;
    let mut writers = Vec::with_capacity(writer_count);
    for i in 0..writer_count {
        let sink =
            RotatingFileSink::open(&dir.join(format!("w{i}.log")), RotationPolicy::None, None)
                .expect("open file sink");
        writers.push(BackgroundFileWriter::spawn(sink, 64));
    }

    for round in 0..12 {
        for writer in &writers {
            let (mut buf, recycler_id) = acquire_byte_buffer();
            buf.extend_from_slice(format!("round-{round}\n").as_bytes());
            let outcome = writer.enqueue(buf, 1_700_000_000_000, 0, false, recycler_id);
            assert!(matches!(outcome, ExportOutcome::Delivered));
        }
    }

    for writer in &writers {
        writer.flush();
        assert!(
            writer.pending_recyclers_is_empty(),
            "pending_recyclers should be drained after flush"
        );
        assert!(!writer.has_pending_recyclers_flag());
        writer.shutdown_and_join();
    }

    let _ = std::fs::remove_dir_all(&dir);
}
