use std::collections::BTreeMap;
use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_logger::{
    ConsoleExporter, DEFAULT_SHOW_TIME, ExportOutcome, Exporter, ExporterConfig, LabelAlign,
    LabelStyle, LogError, LogValue, Logger, LoggerLevel, LoggerService, LoggerType, Message,
    OutputFormat, RedactConfig, detect_color_depth_from, detect_stream_color_depths_from,
    format_duration_ms, format_timestamp_template,
};

use crate::harness::{CaptureExporter, SharedWriter};

#[test]
fn has_external_exporter_tracks_default_console_custom_and_clear_transitions() {
    let service = LoggerService::new();

    // Default ConsoleExporter is registered alongside BufferExporter.
    assert!(service.has_external_exporter());
    let console_id = service
        .console_exporter_id()
        .expect("default ConsoleExporter should be registered");

    // Removing the default ConsoleExporter leaves only BufferExporter.
    assert!(service.remove_exporter(console_id));
    assert!(!service.remove_exporter(console_id));
    assert_eq!(service.console_exporter_id(), None);
    assert!(!service.has_external_exporter());

    // BufferExporter still captures snapshots when ConsoleExporter is removed.
    service.logger("root").info(vec!["buffered only".into()]);
    let snap = service.buffer_snapshot();
    assert_eq!(snap.len(), 1);
    assert_eq!(snap[0].args[0].to_display_string(), "buffered only");

    // Registering and removing a custom exporter toggles has_external_exporter.
    let (cap, _captured) = CaptureExporter::new(3);
    let cap_id = service.register_exporter(cap);
    assert!(service.has_external_exporter());
    assert!(service.remove_exporter(cap_id));
    assert!(!service.has_external_exporter());

    // clear_exporters removes all exporters (including BufferExporter and ConsoleExporter).
    let service2 = LoggerService::new();
    assert!(service2.has_external_exporter());
    service2.clear_exporters();
    assert!(!service2.has_external_exporter());
    assert_eq!(service2.console_exporter_id(), None);
    service2.logger("root").info(vec!["dropped".into()]);
    assert!(service2.buffer_snapshot().is_empty());

    // Registering a new exporter after clear_exporters re-enables has_external_exporter.
    let (cap2, captured2) = CaptureExporter::new(3);
    service2.register_exporter(cap2);
    assert!(service2.has_external_exporter());
    service2.logger("root").info(vec!["after clear".into()]);
    assert_eq!(captured2.lock().unwrap().len(), 1);
}

#[test]
fn console_exporter_formats_pretty_json_and_postcard_with_custom_writer() {
    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_000_555));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));

    // Pretty mode (default) with debug level enabled and multiline output.
    let pretty_writer = SharedWriter::default();
    let pretty_exporter = Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8()),
        pretty_writer.clone(),
    ));
    let pretty_id = service.register_exporter(pretty_exporter);

    let logger = service.logger("app");
    logger.info(vec!["hello %s %d".into(), "world".into(), 42i64.into()]);
    logger.warn(vec!["line1\nline2".into()]);
    logger.error(vec!["boom".into()]);
    logger.debug(vec!["trace".into()]);
    service.flush();

    let pretty_out = pretty_writer.take_string();
    assert_eq!(
        pretty_out,
        "[I] app hello world 42\n[W] app line1\n    line2\n[E] app boom\n[D] app trace\n"
    );
    assert!(service.remove_exporter(pretty_id));

    // Pretty mode with ANSI colors enabled.
    let color_writer = SharedWriter::default();
    let color_exporter = Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new().with_colors(Some(2)),
        color_writer.clone(),
    ));
    let color_id = service.register_exporter(color_exporter);
    logger.info(vec!["colored".into()]);
    service.flush();
    let code = Logger::code("app", Some(2)).unwrap();
    let expected_label = Logger::color(Some(2), code, "app", ";1");
    assert_eq!(
        color_writer.take_string(),
        format!("[I] {expected_label} colored\n")
    );
    assert!(service.remove_exporter(color_id));

    // JSON (NDJSON) mode.
    let json_writer = SharedWriter::default();
    let json_exporter = Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new().with_format(OutputFormat::Json),
        json_writer.clone(),
    ));
    let json_id = service.register_exporter(json_exporter);
    logger.info(vec!["structured %s".into(), "ok".into()]);
    service.flush();
    let json_line = json_writer.take_string();
    assert!(json_line.ends_with('\n'));
    let parsed: serde_json::Value = serde_json::from_str(json_line.trim_end()).unwrap();
    assert_eq!(parsed["ts"], 1_700_000_000_555u64);
    assert_eq!(parsed["level"], 2);
    assert_eq!(parsed["type"], "info");
    assert_eq!(parsed["name"], "app");
    assert_eq!(parsed["msg"], "structured ok");
    assert!(service.remove_exporter(json_id));

    // Postcard binary mode.
    let bin_writer = SharedWriter::default();
    let bin_exporter = Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new().with_format(OutputFormat::Postcard),
        bin_writer.clone(),
    ));
    service.register_exporter(bin_exporter);
    logger.warn(vec!["binary".into()]);
    service.flush();
    let bytes = bin_writer.take_bytes();
    let decoded = Message::from_postcard(&bytes).unwrap();
    assert_eq!(decoded.name.as_ref(), "app");
    assert_eq!(decoded.kind, LoggerType::Warn);
    assert_eq!(decoded.args, vec![LogValue::from("binary")]);
}

#[test]
fn console_exporter_redacts_secrets_and_renders_child_bindings() {
    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_000_999));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));

    // Service-wide redaction for auth headers, plus exporter-level redaction for api_key.
    service.set_redact(Some(RedactConfig::new(["req.authorization"])));

    let pretty_writer = SharedWriter::default();
    let pretty_exporter = Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new().with_redact(RedactConfig::new(["*.api_key"])),
        pretty_writer.clone(),
    ));
    service.register_exporter(pretty_exporter);

    let json_writer = SharedWriter::default();
    let json_exporter = Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new()
            .with_format(OutputFormat::Json)
            .with_redact(RedactConfig::new(["*.api_key"])),
        json_writer.clone(),
    ));
    service.register_exporter(json_exporter);

    let mut req = BTreeMap::new();
    req.insert("authorization".into(), LogValue::from("Bearer secret-jwt"));
    req.insert("method".into(), LogValue::from("POST"));
    let mut payload = BTreeMap::new();
    payload.insert("req".into(), LogValue::Object(req));

    let mut ctx_binding = BTreeMap::new();
    ctx_binding.insert("api_key".into(), LogValue::from("sk-live-123"));
    ctx_binding.insert("tenant".into(), LogValue::from("acme"));

    let child = service
        .logger("http")
        .child([("reqId", LogValue::from("req-7"))])
        .child([("auth", LogValue::Object(ctx_binding))]);

    child.info(vec!["handled %o".into(), LogValue::Object(payload)]);
    service.flush();

    let pretty_out = pretty_writer.take_string();
    assert!(!pretty_out.contains("Bearer secret-jwt"));
    assert!(!pretty_out.contains("sk-live-123"));
    assert!(pretty_out.starts_with("[I] http handled "));
    assert!(pretty_out.contains("\"authorization\":\"[Redacted]\""));
    assert!(pretty_out.contains("\"api_key\":\"[Redacted]\""));
    assert!(pretty_out.contains("\"reqId\":\"req-7\""));
    assert!(pretty_out.contains("\"tenant\":\"acme\""));

    let json_out = json_writer.take_string();
    assert!(!json_out.contains("Bearer secret-jwt"));
    assert!(!json_out.contains("sk-live-123"));
    let parsed: serde_json::Value = serde_json::from_str(json_out.trim_end()).unwrap();
    assert_eq!(parsed["bindings"]["reqId"], "req-7");
    assert_eq!(parsed["bindings"]["auth"]["api_key"], "[Redacted]");
    assert_eq!(parsed["bindings"]["auth"]["tenant"], "acme");
}

#[test]
fn console_exporter_reports_writer_errors_with_failure_suppression() {
    struct FailingWriter;
    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("disk full"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let service = LoggerService::new();
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));

    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new(),
        FailingWriter,
    )));
    let (cap, captured) = CaptureExporter::new(3);
    service.register_exporter(cap);

    let logger = service.logger("root");
    logger.info(vec!["first".into()]);
    logger.info(vec!["second".into()]);
    service.flush();

    let reports: Vec<String> = captured
        .lock()
        .unwrap()
        .iter()
        .filter(|m| m.name.as_ref() == "logger")
        .map(|m| m.args[0].to_display_string())
        .collect();
    assert_eq!(reports, vec!["Error: disk full"]);
}

#[test]
fn console_exporter_detects_color_depth_from_tty_and_env() {
    let empty = |_: &str| None;
    assert_eq!(detect_color_depth_from(false, empty), 0);
    assert_eq!(detect_color_depth_from(true, empty), 1);

    // NO_COLOR disables colors on TTY.
    let no_color = |k: &str| (k == "NO_COLOR").then(|| "1".to_string());
    assert_eq!(detect_color_depth_from(true, no_color), 0);

    // Empty NO_COLOR does not disable colors.
    let empty_no_color = |k: &str| (k == "NO_COLOR").then(String::new);
    assert_eq!(detect_color_depth_from(true, empty_no_color), 1);

    // FORCE_COLOR overrides NO_COLOR and non-TTY.
    let force_2 = |k: &str| match k {
        "FORCE_COLOR" => Some("2".to_string()),
        "NO_COLOR" => Some("1".to_string()),
        _ => None,
    };
    assert_eq!(detect_color_depth_from(false, force_2), 2);

    let force_3 = |k: &str| (k == "FORCE_COLOR").then(|| "3".to_string());
    assert_eq!(detect_color_depth_from(false, force_3), 3);

    let force_0 = |k: &str| (k == "FORCE_COLOR").then(|| "0".to_string());
    assert_eq!(detect_color_depth_from(true, force_0), 0);

    let force_false = |k: &str| (k == "FORCE_COLOR").then(|| "false".to_string());
    assert_eq!(detect_color_depth_from(true, force_false), 0);

    let force_true = |k: &str| (k == "FORCE_COLOR").then(|| "true".to_string());
    assert_eq!(detect_color_depth_from(false, force_true), 1);

    // TERM=dumb disables colors on TTY.
    let dumb = |k: &str| (k == "TERM").then(|| "dumb".to_string());
    assert_eq!(detect_color_depth_from(true, dumb), 0);

    // COLORTERM=truecolor => depth 3; TERM=xterm-256color => depth 2.
    let truecolor = |k: &str| (k == "COLORTERM").then(|| "truecolor".to_string());
    assert_eq!(detect_color_depth_from(true, truecolor), 3);

    let term_256 = |k: &str| (k == "TERM").then(|| "xterm-256color".to_string());
    assert_eq!(detect_color_depth_from(true, term_256), 2);
}

#[test]
fn console_exporter_renders_label_style_show_time_show_diff_and_multiline_indent() {
    // 2023-11-14T22:13:20.000Z = 1_700_000_000_000 ms
    assert_eq!(
        format_timestamp_template(DEFAULT_SHOW_TIME, 1_700_000_000_000),
        "2023-11-14 22:13:20 "
    );
    assert_eq!(format_duration_ms(42), "42ms");
    assert_eq!(format_duration_ms(2_000), "2s");
    assert_eq!(format_duration_ms(120_000), "2m");
    assert_eq!(format_duration_ms(7_200_000), "2h");

    // Left-aligned padded label with margin=2, show_time, and multiline indentation.
    let writer = SharedWriter::default();
    let exporter = ConsoleExporter::with_writer(ExporterConfig::new(), writer.clone())
        .with_label(
            LabelStyle::new()
                .with_width(8)
                .with_margin(2)
                .with_align(LabelAlign::Left),
        )
        .with_show_time(DEFAULT_SHOW_TIME)
        .with_show_diff(true)
        .with_initial_timestamp(1_699_999_999_750);

    let msg = Message {
        sn: 1,
        ts: 1_700_000_000_000,
        name: Arc::from("app"),
        kind: LoggerType::Info,
        level: LoggerLevel::Info.as_u8(),
        args: vec!["line1\nline2".into()],
        fiber: None,
        bindings: Arc::new(BTreeMap::new()),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };
    let rendered = exporter.render(&msg);
    // indent = 3 ("[I]") + 2 (margin) + 20 ("2023-11-14 22:13:20 ") = 25 spaces
    let expected_indent = " ".repeat(25);
    assert_eq!(
        rendered,
        format!("2023-11-14 22:13:20 [I]  app       line1\n{expected_indent}line2 +250ms")
    );

    // Right-aligned padded label with colors enabled and multiline indentation.
    let right_exporter = ConsoleExporter::with_writer(
        ExporterConfig::new().with_colors(Some(2)),
        SharedWriter::default(),
    )
    .with_label(
        LabelStyle::new()
            .with_width(6)
            .with_margin(1)
            .with_align(LabelAlign::Right),
    );
    let code = Logger::code("api", Some(2)).unwrap();
    let colored_label = Logger::color(Some(2), code, "api", ";1");
    let right_msg = Message {
        sn: 2,
        ts: 1_700_000_001_000,
        name: Arc::from("api"),
        kind: LoggerType::Warn,
        level: LoggerLevel::Warn.as_u8(),
        args: vec!["first\nsecond".into()],
        fiber: None,
        bindings: Arc::new(BTreeMap::new()),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };
    // indent = 3 + 1 + 6 + 1 = 11 spaces
    let right_indent = " ".repeat(11);
    assert_eq!(
        right_exporter.render(&right_msg),
        format!("   {colored_label} [W] first\n{right_indent}second")
    );
}

#[test]
fn console_exporter_routes_error_and_warn_to_stderr_and_info_debug_to_stdout() {
    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_000_000));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));

    let stdout_buf = SharedWriter::default();
    let stderr_buf = SharedWriter::default();
    service.register_exporter(Arc::new(ConsoleExporter::with_writers(
        ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8()),
        stdout_buf.clone(),
        stderr_buf.clone(),
    )));

    let logger = service.logger("srv");
    logger.debug(vec!["dbg".into()]);
    logger.info(vec!["inf".into()]);
    logger.warn(vec!["wrn".into()]);
    logger.error(vec!["err".into()]);
    service.flush();

    assert_eq!(stdout_buf.take_string(), "[D] srv dbg\n[I] srv inf\n");
    assert_eq!(stderr_buf.take_string(), "[W] srv wrn\n[E] srv err\n");
}

#[test]
fn console_exporter_swallows_broken_pipe_epipe_gracefully() {
    struct BrokenPipeWriter;
    impl Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let exporter = ConsoleExporter::with_writer(ExporterConfig::new(), BrokenPipeWriter);
    let msg = Message {
        sn: 1,
        ts: 1_700_000_000_000,
        name: Arc::from("pipe"),
        kind: LoggerType::Info,
        level: LoggerLevel::Info.as_u8(),
        args: vec!["hello".into()],
        fiber: None,
        bindings: Arc::new(BTreeMap::new()),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };
    assert_eq!(exporter.export(&msg), ExportOutcome::Delivered);

    let bin_exporter = ConsoleExporter::with_writer(
        ExporterConfig::new().with_format(OutputFormat::Postcard),
        BrokenPipeWriter,
    );
    assert_eq!(bin_exporter.export(&msg), ExportOutcome::Delivered);
}

#[test]
fn console_exporter_single_pass_redaction_and_pre_redacted_dispatch() {
    let mut secret_obj = BTreeMap::new();
    secret_obj.insert("token".to_string(), LogValue::from("super-secret"));
    secret_obj.insert("public".to_string(), LogValue::from("ok"));
    let raw_msg = Message {
        sn: 1,
        ts: 1_700_000_000_200,
        name: Arc::from("auth"),
        kind: LoggerType::Info,
        level: LoggerLevel::Info.as_u8(),
        args: vec!["payload %o".into(), LogValue::Object(secret_obj.clone())],
        fiber: None,
        bindings: Arc::new(BTreeMap::from([(
            "token".to_string(),
            LogValue::from("binding-secret"),
        )])),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };

    // Direct render() and export() apply pre-compiled redaction once.
    let writer = SharedWriter::default();
    let mut cfg = ExporterConfig::new().with_format(OutputFormat::Json);
    cfg.meta.redact = Some(RedactConfig::new(["token"]));
    let exporter = ConsoleExporter::with_writer(cfg, writer.clone());

    let rendered = exporter.render(&raw_msg);
    assert!(!rendered.contains("super-secret"));
    assert!(!rendered.contains("binding-secret"));
    assert!(rendered.contains("[Redacted]"));

    assert_eq!(exporter.export(&raw_msg), ExportOutcome::Delivered);
    exporter.flush();
    let exported = writer.take_string();
    assert!(!exported.contains("super-secret"));
    assert!(!exported.contains("binding-secret"));
    assert!(exported.contains("[Redacted]"));

    // export_pre_redacted() skips duplicate redaction when called directly.
    assert_eq!(
        exporter.export_pre_redacted(&raw_msg),
        ExportOutcome::Delivered
    );
    exporter.flush();
    let pre_redacted_out = writer.take_string();
    assert!(pre_redacted_out.contains("super-secret"));
    assert!(pre_redacted_out.contains("binding-secret"));

    // Dispatch through LoggerService calls export_pre_redacted() after redacting once.
    struct TrackPreRedactedExporter {
        export_calls: Arc<AtomicUsize>,
        pre_redacted_calls: Arc<AtomicUsize>,
    }
    impl Exporter for TrackPreRedactedExporter {
        fn config(&self) -> Result<ExporterConfig, LogError> {
            Ok(ExporterConfig::new().with_redact(RedactConfig::new(["token"])))
        }
        fn export(&self, _message: &Message) -> ExportOutcome {
            self.export_calls.fetch_add(1, Ordering::SeqCst);
            ExportOutcome::Delivered
        }
        fn export_pre_redacted(&self, message: &Message) -> ExportOutcome {
            self.pre_redacted_calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(
                message.bindings.get("token"),
                Some(&LogValue::from("[Redacted]"))
            );
            ExportOutcome::Delivered
        }
    }

    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_000_200));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));

    let dispatch_writer = SharedWriter::default();
    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new().with_redact(RedactConfig::new(["token"])),
        dispatch_writer.clone(),
    )));
    let export_calls = Arc::new(AtomicUsize::new(0));
    let pre_redacted_calls = Arc::new(AtomicUsize::new(0));
    service.register_exporter(Arc::new(TrackPreRedactedExporter {
        export_calls: Arc::clone(&export_calls),
        pre_redacted_calls: Arc::clone(&pre_redacted_calls),
    }));

    service
        .logger("auth")
        .child([("token", LogValue::from("binding-secret"))])
        .info(vec!["payload %o".into(), LogValue::Object(secret_obj)]);
    service.flush();

    assert_eq!(export_calls.load(Ordering::SeqCst), 0);
    assert_eq!(pre_redacted_calls.load(Ordering::SeqCst), 1);
    let dispatched = dispatch_writer.take_string();
    assert!(!dispatched.contains("super-secret"));
    assert!(!dispatched.contains("binding-secret"));
    assert!(dispatched.contains("[Redacted]"));
}

#[test]
fn console_exporter_per_stream_colors_across_all_four_tty_combinations() {
    let env_256 = |k: &str| (k == "TERM").then(|| "xterm-256color".to_string());

    for (stdout_tty, stderr_tty) in [(false, false), (true, false), (false, true), (true, true)] {
        let (stdout_depth, stderr_depth) =
            detect_stream_color_depths_from(stdout_tty, stderr_tty, env_256);
        assert_eq!(stdout_depth > 0, stdout_tty);
        assert_eq!(stderr_depth > 0, stderr_tty);

        let out_writer = SharedWriter::default();
        let err_writer = SharedWriter::default();
        let exporter = ConsoleExporter::with_writers(
            ExporterConfig::new().with_default_level(LoggerLevel::Debug.as_u8()),
            out_writer.clone(),
            err_writer.clone(),
        )
        .with_stream_colors(
            (stdout_depth > 0).then_some(stdout_depth),
            (stderr_depth > 0).then_some(stderr_depth),
        );

        let service = LoggerService::with_clock(Arc::new(|| 1_700_000_001_000));
        let console_id = service.console_exporter_id().unwrap();
        assert!(service.remove_exporter(console_id));
        service.register_exporter(Arc::new(exporter));

        let logger = service.logger("app");
        logger.info(vec!["out-info".into()]);
        logger.debug(vec!["out-debug".into()]);
        logger.warn(vec!["err-warn".into()]);
        logger.error(vec!["err-error".into()]);
        service.flush();

        let stdout_text = out_writer.take_string();
        let stderr_text = err_writer.take_string();

        assert!(stdout_text.contains("out-info"));
        assert!(stdout_text.contains("out-debug"));
        assert!(stderr_text.contains("err-warn"));
        assert!(stderr_text.contains("err-error"));

        assert_eq!(
            stdout_text.contains("\x1b["),
            stdout_tty,
            "stdout ANSI mismatch for ({stdout_tty}, {stderr_tty}): {stdout_text:?}"
        );
        assert_eq!(
            stderr_text.contains("\x1b["),
            stderr_tty,
            "stderr ANSI mismatch for ({stdout_tty}, {stderr_tty}): {stderr_text:?}"
        );
    }

    // Explicit ExporterConfig::with_colors applies to both streams when with_stream_colors is unused.
    let out_writer = SharedWriter::default();
    let err_writer = SharedWriter::default();
    let exporter = ConsoleExporter::with_writers(
        ExporterConfig::new().with_colors(Some(2)),
        out_writer.clone(),
        err_writer.clone(),
    );
    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_001_000));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));
    service.register_exporter(Arc::new(exporter));
    let logger = service.logger("cfg");
    logger.info(vec!["colored-out".into()]);
    logger.error(vec!["colored-err".into()]);
    service.flush();
    assert!(out_writer.take_string().contains("\x1b["));
    assert!(err_writer.take_string().contains("\x1b["));
}
