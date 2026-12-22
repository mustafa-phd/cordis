use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use sonic_rs::JsonValueTrait;

use cordis_logger::{
    ConsoleExporter, ExportOutcome, Exporter, ExporterConfig, ExporterMeta, LogError,
    LogLevelFilter, LogValue, LoggerLevel, LoggerService, LoggerType, Message, OutputFormat,
    RedactConfig, SamplingPolicy, TraceContext, current_trace_context, parse_log_level,
    parse_log_level_filter, resolve_env_log_filter_from, scope_trace_context,
    spawn_with_trace_context, with_sync_trace_context,
};

use crate::harness::SharedWriter;

#[test]
fn cached_env_log_level_and_refresh_update_atomic_fast_path() {
    assert_eq!(LoggerLevel::parse("  ERROR "), Some(LoggerLevel::Error));
    assert_eq!(LoggerLevel::parse("WaRn"), Some(LoggerLevel::Warn));
    assert_eq!(LoggerLevel::parse("InFo"), Some(LoggerLevel::Info));
    assert_eq!(LoggerLevel::parse("debug"), Some(LoggerLevel::Debug));
    assert_eq!(LoggerLevel::parse("trace"), None);

    let clock_calls = Arc::new(AtomicUsize::new(0));
    let clock_clone = Arc::clone(&clock_calls);
    let service = LoggerService::with_clock(Arc::new(move || {
        clock_clone.fetch_add(1, Ordering::SeqCst);
        1_700_000_000_000
    }));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));

    let writer = SharedWriter::default();
    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new(),
        writer.clone(),
    )));

    // Start from deterministic unset env level (default Info = 2).
    assert_eq!(service.refresh_env_log_level_from(|_| None), None);
    let logger = service.logger("env");
    logger.debug(vec!["filtered-1".into()]);
    assert_eq!(service.sequence_number(), 0);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 0);
    assert!(writer.take_string().is_empty());

    // Refresh to debug via CORDIS_LOG_LEVEL.
    assert_eq!(
        service.refresh_env_log_level_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| "DEBUG".into())),
        Some(LoggerLevel::Debug.as_u8())
    );
    logger.debug(vec!["accepted-debug".into()]);
    service.flush();
    assert_eq!(service.sequence_number(), 1);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 1);
    assert_eq!(writer.take_string(), "[D] env accepted-debug\n");

    // Refresh to error via LOG_LEVEL fallback.
    assert_eq!(
        service.refresh_env_log_level_from(|k| (k == "LOG_LEVEL").then(|| "Error".into())),
        Some(LoggerLevel::Error.as_u8())
    );
    logger.info(vec!["filtered-info".into()]);
    logger.warn(vec!["filtered-warn".into()]);
    service.flush();
    assert_eq!(service.sequence_number(), 1);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 1);
    assert!(writer.take_string().is_empty());

    logger.error(vec!["accepted-error".into()]);
    service.flush();
    assert_eq!(service.sequence_number(), 2);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 2);
    assert_eq!(writer.take_string(), "[E] env accepted-error\n");

    // Refresh back to unset (Info default) and verify live refresh_env_log_level compiles/runs.
    assert_eq!(service.refresh_env_log_level_from(|_| None), None);
    logger.info(vec!["accepted-info".into()]);
    service.flush();
    assert_eq!(service.sequence_number(), 3);
    assert_eq!(writer.take_string(), "[I] env accepted-info\n");

    let _ = service.refresh_env_log_level();
}

#[test]
fn atomic_fast_path_preserves_broken_config_exporter_and_logger_level_override() {
    let clock_calls = Arc::new(AtomicUsize::new(0));
    let clock_clone = Arc::clone(&clock_calls);
    let service = LoggerService::with_clock(Arc::new(move || {
        clock_clone.fetch_add(1, Ordering::SeqCst);
        1_700_000_000_100
    }));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));
    service.refresh_env_log_level_from(|_| None);

    let writer = SharedWriter::default();
    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new(),
        writer.clone(),
    )));

    // Per-logger debug override must bypass the default Info fast path.
    let verbose = service.logger_with_options("verbose", Some(LoggerLevel::Debug.as_u8()), None);
    verbose.debug(vec!["override-debug".into()]);
    service.flush();
    assert_eq!(service.sequence_number(), 1);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 1);
    assert_eq!(writer.take_string(), "[D] verbose override-debug\n");

    // Default logger debug is skipped on the atomic fast path.
    let root = service.logger("root");
    root.debug(vec!["skipped-debug".into()]);
    assert_eq!(service.sequence_number(), 1);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 1);

    // Registering a custom BrokenConfigExporter (no shared_config override) marks service dynamic.
    struct BrokenConfigExporter;
    impl Exporter for BrokenConfigExporter {
        fn config(&self) -> Result<ExporterConfig, LogError> {
            Err(LogError::new("broken dynamic config"))
        }
        fn export(&self, _message: &Message) -> ExportOutcome {
            ExportOutcome::Delivered
        }
    }
    let broken_id = service.register_exporter(Arc::new(BrokenConfigExporter));
    root.debug(vec!["triggers-broken-config".into()]);
    root.debug(vec!["deduped-broken-config".into()]);
    service.flush();
    assert_eq!(
        writer.take_string(),
        "[E] logger Error: broken dynamic config\n"
    );

    // Removing BrokenConfigExporter restores the atomic fast path.
    assert!(service.remove_exporter(broken_id));
    let sn_before = service.sequence_number();
    let clock_before = clock_calls.load(Ordering::SeqCst);
    root.debug(vec!["fast-path-restored".into()]);
    assert_eq!(service.sequence_number(), sn_before);
    assert_eq!(clock_calls.load(Ordering::SeqCst), clock_before);
    assert!(writer.take_string().is_empty());
}

#[test]
fn log_level_filter_parsing_directives_whitespace_and_invalid_handling() {
    // Scalar levels (names & numeric).
    let scalar = parse_log_level_filter("debug").unwrap();
    assert_eq!(scalar.default_level(), Some(LoggerLevel::Debug.as_u8()));
    assert_eq!(scalar.max_level(), Some(3));
    assert_eq!(scalar.resolve("anything"), Some(3));

    let numeric = parse_log_level_filter(" 1 ").unwrap();
    assert_eq!(numeric.default_level(), Some(1));

    // Multi-directive with whitespace and trailing/empty commas.
    let multi =
        LogLevelFilter::parse(" info , http = debug , db::pool = warn , app:auth = error , , ")
            .unwrap();
    assert_eq!(multi.default_level(), Some(LoggerLevel::Info.as_u8()));
    assert_eq!(multi.resolve("http"), Some(LoggerLevel::Debug.as_u8()));
    assert_eq!(multi.resolve("db::pool"), Some(LoggerLevel::Warn.as_u8()));
    assert_eq!(multi.resolve("app:auth"), Some(LoggerLevel::Error.as_u8()));
    assert_eq!(multi.resolve("other"), Some(LoggerLevel::Info.as_u8()));
    assert_eq!(multi.max_level(), Some(LoggerLevel::Debug.as_u8()));

    // Target-only directive (no default level).
    let target_only = LogLevelFilter::parse("http=debug").unwrap();
    assert_eq!(target_only.default_level(), None);
    assert_eq!(target_only.resolve("http"), Some(3));
    assert_eq!(target_only.resolve("other"), None);

    // `default=...` and last-write-wins for duplicates.
    let dup = LogLevelFilter::parse("default=warn,http=error,http=debug").unwrap();
    assert_eq!(dup.default_level(), Some(LoggerLevel::Warn.as_u8()));
    assert_eq!(dup.resolve("http"), Some(LoggerLevel::Debug.as_u8()));

    // Lenient parsing skips malformed tokens when valid directives exist, and returns None when none are valid.
    let lenient = LogLevelFilter::parse("info,bad=nope,=debug,http=,http=debug,bogus").unwrap();
    assert_eq!(lenient.default_level(), Some(LoggerLevel::Info.as_u8()));
    assert_eq!(lenient.resolve("http"), Some(LoggerLevel::Debug.as_u8()));
    assert_eq!(lenient.resolve_target("bad"), None);

    assert!(LogLevelFilter::parse("").is_none());
    assert!(LogLevelFilter::parse("   , , ").is_none());
    assert!(LogLevelFilter::parse("invalid").is_none());
    assert!(LogLevelFilter::parse("=debug").is_none());
    assert!(LogLevelFilter::parse("http=").is_none());
    assert!(LogLevelFilter::parse("http=trace").is_none());
    assert!(LogLevelFilter::parse("a=b=c").is_none());

    // Strict parsing (FromStr) rejects any malformed directive.
    assert!("info,http=debug".parse::<LogLevelFilter>().is_ok());
    assert!("".parse::<LogLevelFilter>().is_err());
    assert!("info,bogus".parse::<LogLevelFilter>().is_err());
    assert!("info,=debug".parse::<LogLevelFilter>().is_err());
    assert!("info,http=".parse::<LogLevelFilter>().is_err());
    assert!("info,http=trace".parse::<LogLevelFilter>().is_err());

    // to_levels_map and ExporterConfig::with_level_filter round-trip.
    let map = multi.to_levels_map();
    assert_eq!(map.get("default"), Some(&2));
    assert_eq!(map.get("http"), Some(&3));
    assert_eq!(map.get("db::pool"), Some(&1));
    assert_eq!(map.get("app:auth"), Some(&0));

    let cfg = ExporterConfig::new().with_level_filter(&multi);
    assert_eq!(cfg.meta.levels.as_ref(), Some(&map));
}

#[test]
fn hierarchical_prefix_inheritance_colon_and_double_colon_in_filter_and_dispatch() {
    // 1. Direct LogLevelFilter longest-prefix matching for `:` and `::`.
    let filter = LogLevelFilter::parse(
        "error,http=debug,http:client=warn,db=info,db::pool=error,app:auth=debug",
    )
    .unwrap();

    assert_eq!(filter.resolve("http"), Some(3));
    assert_eq!(filter.resolve("http:server"), Some(3));
    assert_eq!(filter.resolve("http::server"), Some(3));
    assert_eq!(filter.resolve("http:client"), Some(1));
    assert_eq!(filter.resolve("http:client:pool"), Some(1));
    assert_eq!(filter.resolve("http:client::retry"), Some(1));
    assert_eq!(filter.resolve("db"), Some(2));
    assert_eq!(filter.resolve("db::query"), Some(2));
    assert_eq!(filter.resolve("db::pool"), Some(0));
    assert_eq!(filter.resolve("db::pool::conn"), Some(0));
    assert_eq!(filter.resolve("app:auth:jwt"), Some(3));
    // Non-boundary names must NOT inherit `http` or `db`.
    assert_eq!(filter.resolve("https"), Some(0));
    assert_eq!(filter.resolve("http_server"), Some(0));
    assert_eq!(filter.resolve("db2"), Some(0));
    assert_eq!(filter.resolve(":http"), Some(0));
    assert_eq!(filter.resolve("http:"), Some(3));

    // 2. CORDIS_LOG_LEVEL vs LOG_LEVEL precedence with directives.
    let resolved = resolve_env_log_filter_from(|k| match k {
        "CORDIS_LOG_LEVEL" => Some("warn,http=debug".into()),
        "LOG_LEVEL" => Some("error".into()),
        _ => None,
    })
    .unwrap();
    assert_eq!(resolved.default_level(), Some(1));
    assert_eq!(resolved.resolve("http:client"), Some(3));

    let fallback = resolve_env_log_filter_from(|k| match k {
        "CORDIS_LOG_LEVEL" => Some("not-a-level".into()),
        "LOG_LEVEL" => Some("error,db::pool=debug".into()),
        _ => None,
    })
    .unwrap();
    assert_eq!(fallback.default_level(), Some(0));
    assert_eq!(fallback.resolve("db::pool::conn"), Some(3));

    // 3. LoggerService::dispatch with env directive filter + atomic fast path.
    let clock_calls = Arc::new(AtomicUsize::new(0));
    let clock_clone = Arc::clone(&clock_calls);
    let service = LoggerService::with_clock(Arc::new(move || {
        clock_clone.fetch_add(1, Ordering::SeqCst);
        1_700_000_000_500
    }));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));

    let writer = SharedWriter::default();
    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new(),
        writer.clone(),
    )));

    let applied = service
        .refresh_env_log_filter_from(|k| {
            (k == "CORDIS_LOG_LEVEL").then(|| "error,http=debug,http:client=warn".into())
        })
        .unwrap();
    assert_eq!(applied.default_level(), Some(0));

    service.logger("http:server").debug(vec!["srv-dbg".into()]);
    service.logger("http::ws").debug(vec!["ws-dbg".into()]);
    service
        .logger("http:client:v2")
        .info(vec!["cli-info-filtered".into()]);
    service
        .logger("http:client:v2")
        .warn(vec!["cli-warn".into()]);
    service.logger("https").info(vec!["https-filtered".into()]);
    service.logger("other").warn(vec!["other-filtered".into()]);
    service.logger("other").error(vec!["other-err".into()]);
    service.flush();

    assert_eq!(service.sequence_number(), 4);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 4);
    assert_eq!(
        writer.take_string(),
        "[D] http:server srv-dbg\n[D] http::ws ws-dbg\n[W] http:client:v2 cli-warn\n[E] other other-err\n"
    );

    // 4. ExporterMeta.levels hierarchical prefix matching & precedence over env filter.
    let exp_writer = SharedWriter::default();
    let exp_cfg = ExporterConfig::new()
        .with_default_level(LoggerLevel::Error.as_u8())
        .with_level("db", LoggerLevel::Info.as_u8())
        .with_level("db::pool", LoggerLevel::Debug.as_u8());
    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        exp_cfg,
        exp_writer.clone(),
    )));

    service.logger("db::query").info(vec!["q-info".into()]);
    service
        .logger("db::query")
        .debug(vec!["q-dbg-filtered".into()]);
    service
        .logger("db::pool::conn")
        .debug(vec!["pool-dbg".into()]);
    // Env has http=debug, but exp_cfg has default=error so exp_writer suppresses http:server debug.
    service
        .logger("http:server")
        .debug(vec!["srv-only-env".into()]);
    service.flush();

    assert_eq!(
        exp_writer.take_string(),
        "[I] db::query q-info\n[D] db::pool::conn pool-dbg\n"
    );
    assert_eq!(writer.take_string(), "[D] http:server srv-only-env\n");
}

#[test]
fn child_logger_level_overrides_without_mutating_parent() {
    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_000_900));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));
    service.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| "warn".into()));

    let writer = SharedWriter::default();
    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new(),
        writer.clone(),
    )));

    let parent = service.logger("api");
    let verbose_child = parent.child_with_level(
        [("reqId", LogValue::from("r1"))],
        Some(LoggerLevel::Debug.as_u8()),
    );
    let quiet_grandchild = verbose_child.child_with_level(
        [("step", LogValue::from("auth"))],
        Some(LoggerLevel::Error.as_u8()),
    );
    let inherited_env_child =
        verbose_child.child_with_level([("mode", LogValue::from("env"))], None);
    let cloned_info = parent.with_level(Some(LoggerLevel::Info.as_u8()));

    // Parent stays unchanged (env=warn -> debug/info suppressed).
    assert_eq!(parent.level, None);
    parent.debug(vec!["parent-dbg-filtered".into()]);
    parent.warn(vec!["parent-warn".into()]);

    // Verbose child overrides env=warn to debug and merges bindings.
    assert_eq!(verbose_child.level, Some(LoggerLevel::Debug.as_u8()));
    verbose_child.debug(vec!["child-dbg".into()]);

    // Quiet grandchild overrides verbose child to error and merges both bindings.
    assert_eq!(quiet_grandchild.level, Some(LoggerLevel::Error.as_u8()));
    quiet_grandchild.warn(vec!["grandchild-warn-filtered".into()]);
    quiet_grandchild.error(vec!["grandchild-err".into()]);

    // Clearing level override with None falls back to env=warn.
    assert_eq!(inherited_env_child.level, None);
    inherited_env_child.info(vec!["env-child-info-filtered".into()]);
    inherited_env_child.warn(vec!["env-child-warn".into()]);

    // with_level clones without mutating parent.
    assert_eq!(cloned_info.level, Some(LoggerLevel::Info.as_u8()));
    cloned_info.info(vec!["cloned-info".into()]);
    cloned_info.debug(vec!["cloned-dbg-filtered".into()]);

    service.flush();
    assert_eq!(
        writer.take_string(),
        concat!(
            "[W] api parent-warn\n",
            "[D] api child-dbg {\"reqId\":\"r1\"}\n",
            "[E] api grandchild-err {\"reqId\":\"r1\",\"step\":\"auth\"}\n",
            "[W] api env-child-warn {\"mode\":\"env\",\"reqId\":\"r1\"}\n",
            "[I] api cloned-info\n",
        )
    );
}

#[test]
fn trace_context_parse_traceparent_validation_and_round_trip() {
    let valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let ctx = TraceContext::parse_traceparent(valid).expect("valid traceparent");
    assert_eq!(ctx.trace_id_hex(), "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(ctx.span_id_hex(), "00f067aa0ba902b7");
    assert_eq!(ctx.trace_flags, 0x01);
    assert_eq!(ctx.trace_flags_hex(), "01");
    assert!(ctx.is_sampled());
    assert_eq!(ctx.to_traceparent(), valid);

    let unsampled = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00";
    let ctx0 = TraceContext::parse_traceparent(unsampled).expect("unsampled traceparent");
    assert!(!ctx0.is_sampled());
    assert_eq!(ctx0.to_traceparent(), unsampled);

    // Future version (non-ff) of 55 bytes is accepted.
    let v01 = "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    assert!(TraceContext::parse_traceparent(v01).is_some());

    // Rejections:
    // Wrong lengths
    assert!(TraceContext::parse_traceparent("").is_none());
    assert!(
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0")
            .is_none()
    );
    assert!(
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-010")
            .is_none()
    );
    // Invalid separators
    assert!(
        TraceContext::parse_traceparent("00_4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .is_none()
    );
    assert!(
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736/00f067aa0ba902b7-01")
            .is_none()
    );
    assert!(
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7:01")
            .is_none()
    );
    // Uppercase hex (non-lowercase)
    assert!(
        TraceContext::parse_traceparent("00-4BF92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .is_none()
    );
    assert!(
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00F067aa0ba902b7-01")
            .is_none()
    );
    assert!(
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0A")
            .is_none()
    );
    // Invalid hex character
    assert!(
        TraceContext::parse_traceparent("00-4gf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .is_none()
    );
    // All-zero trace_id
    assert!(
        TraceContext::parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01")
            .is_none()
    );
    // All-zero span_id
    assert!(
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01")
            .is_none()
    );
    // Forbidden version ff
    assert!(
        TraceContext::parse_traceparent("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .is_none()
    );
}

#[tokio::test]
async fn async_scope_trace_context_attaches_fields_in_message_json_pretty_and_postcard() {
    let ctx =
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .unwrap();
    let inner_ctx =
        TraceContext::parse_traceparent("00-11111111111111111111111111111111-2222222222222222-00")
            .unwrap();

    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_005_000));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));

    let json_writer = SharedWriter::default();
    let pretty_writer = SharedWriter::default();
    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new().with_format(OutputFormat::Json),
        json_writer.clone(),
    )));
    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new().with_format(OutputFormat::Pretty),
        pretty_writer.clone(),
    )));

    let logger = service.logger("http");

    // Outside scope: no trace context attached.
    assert_eq!(current_trace_context(), None);
    logger.info(vec!["outside".into()]);

    // Inside async scope: trace fields attached automatically across await points.
    scope_trace_context(ctx, async {
        assert_eq!(current_trace_context(), Some(ctx));
        tokio::task::yield_now().await;
        logger.info(vec!["inside-async".into()]);

        // Sync override inside async scope restores outer async context on exit.
        with_sync_trace_context(inner_ctx, || {
            assert_eq!(current_trace_context(), Some(inner_ctx));
            logger.info(vec!["inside-sync-override".into()]);
        });
        assert_eq!(current_trace_context(), Some(ctx));
    })
    .await;

    // Spawned task with trace context.
    let spawned_logger = logger.clone();
    spawn_with_trace_context(ctx, async move {
        spawned_logger.info(vec!["from-spawned-task".into()]);
    })
    .await
    .unwrap();

    assert_eq!(current_trace_context(), None);
    service.flush();

    let buf = service.buffer_snapshot();
    assert_eq!(buf.len(), 4);

    // 0: outside
    assert_eq!(buf[0].trace_id, None);
    assert_eq!(buf[0].span_id, None);
    assert_eq!(buf[0].trace_flags, None);

    // 1: inside-async
    assert_eq!(
        buf[1].trace_id.as_deref(),
        Some("4bf92f3577b34da6a3ce929d0e0e4736")
    );
    assert_eq!(buf[1].span_id.as_deref(), Some("00f067aa0ba902b7"));
    assert_eq!(buf[1].trace_flags, Some(1));

    // 2: inside-sync-override
    assert_eq!(
        buf[2].trace_id.as_deref(),
        Some("11111111111111111111111111111111")
    );
    assert_eq!(buf[2].span_id.as_deref(), Some("2222222222222222"));
    assert_eq!(buf[2].trace_flags, Some(0));

    // 3: from-spawned-task
    assert_eq!(
        buf[3].trace_id.as_deref(),
        Some("4bf92f3577b34da6a3ce929d0e0e4736")
    );
    assert_eq!(buf[3].span_id.as_deref(), Some("00f067aa0ba902b7"));
    assert_eq!(buf[3].trace_flags, Some(1));

    // Verify JSON output omits trace fields when None and includes them when Some.
    let json_text = json_writer.take_string();
    let json_lines: Vec<sonic_rs::Value> = json_text
        .lines()
        .map(|l| sonic_rs::from_str(l).unwrap())
        .collect();
    assert_eq!(json_lines.len(), 4);
    assert!(json_lines[0].get("trace_id").is_none());
    assert!(json_lines[0].get("span_id").is_none());
    assert!(json_lines[0].get("trace_flags").is_none());
    assert_eq!(
        json_lines[1]["trace_id"],
        "4bf92f3577b34da6a3ce929d0e0e4736"
    );
    assert_eq!(json_lines[1]["span_id"], "00f067aa0ba902b7");
    assert_eq!(json_lines[1]["trace_flags"], 1);

    // Verify pretty output omits trace fields when None and includes them when Some.
    let pretty_text = pretty_writer.take_string();
    let pretty_lines: Vec<&str> = pretty_text.lines().collect();
    assert_eq!(pretty_lines[0], "[I] http outside");
    assert_eq!(
        pretty_lines[1],
        "[I] http inside-async trace_id=4bf92f3577b34da6a3ce929d0e0e4736 span_id=00f067aa0ba902b7 trace_flags=01"
    );

    // Verify postcard round-trip preserves trace fields.
    let encoded = buf[1].to_postcard().unwrap();
    let decoded = Message::from_postcard(&encoded).unwrap();
    assert_eq!(decoded, buf[1]);
}

#[test]
fn logger_with_trace_context_explicit_attachment_inheritance_and_override() {
    let ambient =
        TraceContext::parse_traceparent("00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-00")
            .unwrap();
    let explicit =
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .unwrap();

    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_006_000));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));

    let parent = service.logger("svc");
    let bound = parent.with_trace_context(explicit);
    let child = bound.child([("req", LogValue::from("r1"))]);
    let cleared = bound.without_trace_context();

    // Parent was not mutated.
    assert_eq!(parent.trace_context, None);
    assert_eq!(bound.trace_context, Some(explicit));
    assert_eq!(child.trace_context, Some(explicit));
    assert_eq!(cleared.trace_context, None);

    // Explicit trace context works without any ambient scope.
    bound.info(vec!["explicit-only".into()]);
    child.info(vec!["child-inherits".into()]);

    // Explicit trace context overrides ambient scope; cleared logger falls back to ambient.
    with_sync_trace_context(ambient, || {
        bound.info(vec!["explicit-wins".into()]);
        cleared.info(vec!["falls-back-to-ambient".into()]);
    });

    let buf = service.buffer_snapshot();
    assert_eq!(buf.len(), 4);
    for msg in &buf[0..3] {
        assert_eq!(
            msg.trace_id.as_deref(),
            Some("4bf92f3577b34da6a3ce929d0e0e4736")
        );
        assert_eq!(msg.span_id.as_deref(), Some("00f067aa0ba902b7"));
        assert_eq!(msg.trace_flags, Some(1));
    }
    assert_eq!(
        buf[3].trace_id.as_deref(),
        Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    );
    assert_eq!(buf[3].span_id.as_deref(), Some("bbbbbbbbbbbbbbbb"));
    assert_eq!(buf[3].trace_flags, Some(0));
}

#[test]
fn message_serialization_backwards_compatible_for_json_and_legacy_postcard() {
    #[derive(serde::Serialize)]
    struct LegacyMessage {
        sn: u64,
        ts: u64,
        name: String,
        #[serde(rename = "type")]
        kind: LoggerType,
        level: u8,
        args: Vec<LogValue>,
        fiber: Option<String>,
        bindings: BTreeMap<String, LogValue>,
    }

    let legacy = LegacyMessage {
        sn: 7,
        ts: 1_700_000_007_000,
        name: "legacy".to_string(),
        kind: LoggerType::Info,
        level: LoggerLevel::Info.as_u8(),
        args: vec!["compat".into()],
        fiber: Some("root".to_string()),
        bindings: BTreeMap::new(),
    };

    // Legacy 8-field postcard payload decodes cleanly via Message::from_postcard.
    let legacy_bytes = postcard::to_allocvec(&legacy).unwrap();
    let decoded = Message::from_postcard(&legacy_bytes).unwrap();
    assert_eq!(decoded.sn, 7);
    assert_eq!(decoded.name.as_ref(), "legacy");
    assert_eq!(decoded.trace_id, None);
    assert_eq!(decoded.span_id, None);
    assert_eq!(decoded.trace_flags, None);

    // JSON serialization omits trace fields when None, and legacy JSON deserializes cleanly.
    let json_val = sonic_rs::to_value(&decoded).unwrap();
    assert!(json_val.get("trace_id").is_none());
    assert!(json_val.get("span_id").is_none());
    assert!(json_val.get("trace_flags").is_none());

    let legacy_json = sonic_rs::to_string(&legacy).unwrap();
    let from_legacy_json: Message = sonic_rs::from_str(&legacy_json).unwrap();
    assert_eq!(from_legacy_json, decoded);
}

#[test]
fn logger_level_off_parsing_ordering_and_filter_max_level() {
    let off = LoggerLevel::Off.as_u8();
    let err = LoggerLevel::Error.as_u8();
    let info = LoggerLevel::Info.as_u8();
    assert_eq!((off, err, LoggerLevel::Debug.as_u8()), (u8::MAX, 0, 3));
    assert!(LoggerLevel::Off < LoggerLevel::Error && LoggerLevel::Error < LoggerLevel::Warn);
    assert!(LoggerLevel::Warn < LoggerLevel::Info && LoggerLevel::Info < LoggerLevel::Debug);
    assert_eq!(LoggerLevel::parse("off"), Some(LoggerLevel::Off));
    assert_eq!(LoggerLevel::parse("  OfF "), Some(LoggerLevel::Off));
    assert_eq!("OFF".parse::<LoggerLevel>().ok(), Some(LoggerLevel::Off));

    let global_off = LogLevelFilter::parse("off").unwrap();
    assert_eq!(global_off.default_level(), Some(off));
    assert_eq!(global_off.max_level(), Some(off));
    assert_eq!(global_off.resolve("any"), Some(off));

    let noisy_off = LogLevelFilter::parse("info,noisy=off").unwrap();
    assert_eq!(noisy_off.default_level(), Some(info));
    assert_eq!(noisy_off.max_level(), Some(info));
    assert_eq!(noisy_off.resolve("noisy"), Some(off));
    assert_eq!(noisy_off.resolve("noisy::child"), Some(off));
    assert_eq!(noisy_off.resolve("other"), Some(info));
    assert!("info,noisy=off".parse::<LogLevelFilter>().is_ok());

    let off_with_err = LogLevelFilter::parse("off,critical=error").unwrap();
    assert_eq!(off_with_err.default_level(), Some(off));
    assert_eq!(off_with_err.max_level(), Some(err));
    assert_eq!(off_with_err.resolve("critical"), Some(err));
    assert_eq!(off_with_err.resolve("other"), Some(off));

    let target_only_off = LogLevelFilter::parse("noisy=off").unwrap();
    assert_eq!(target_only_off.default_level(), None);
    assert_eq!(target_only_off.max_level(), Some(off));
    assert_eq!(
        LogLevelFilter::new().with_default(info),
        LogLevelFilter::parse("info").unwrap()
    );
}

#[test]
fn logger_level_off_silences_errors_in_o1_and_supports_runtime_reload_and_spans() {
    let clock_calls = Arc::new(AtomicUsize::new(0));
    let clock_clone = Arc::clone(&clock_calls);
    let service = LoggerService::with_clock(Arc::new(move || {
        clock_clone.fetch_add(1, Ordering::SeqCst);
        1_700_000_010_000
    }));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));

    let writer = SharedWriter::default();
    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new(),
        writer.clone(),
    )));

    // Clear initial env filter and verify getter/setter round-trip.
    service.set_level_filter(None);
    assert_eq!(service.level_filter(), None);

    // 1. Global Off silences Error..Debug with zero sequence/clock increments.
    let off_filter = LogLevelFilter::parse("off").unwrap();
    service.set_level_filter(Some(off_filter.clone()));
    assert_eq!(service.level_filter(), Some(off_filter));

    let root = service.logger("root");
    root.error(vec!["suppressed-err".into()]);
    root.warn(vec!["suppressed-warn".into()]);
    root.info(vec!["suppressed-info".into()]);
    root.debug(vec!["suppressed-dbg".into()]);
    service.flush();
    assert_eq!(service.sequence_number(), 0);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 0);
    assert!(writer.take_string().is_empty());

    // 2. Default Off with Error child allows only that target's Error.
    service.set_level_filter(LogLevelFilter::parse("off,critical=error"));
    service.logger("noisy").error(vec!["noisy-err-off".into()]);
    service
        .logger("critical")
        .warn(vec!["critical-warn-off".into()]);
    assert_eq!(service.sequence_number(), 0);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 0);

    service
        .logger("critical")
        .error(vec!["critical-err-ok".into()]);
    service.flush();
    assert_eq!(service.sequence_number(), 1);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 1);
    assert_eq!(writer.take_string(), "[E] critical critical-err-ok\n");

    // 3. Runtime reload to "info,noisy=off" silences noisy errors while enabling other info.
    let mixed = LogLevelFilter::parse("info,noisy=off").unwrap();
    service.set_level_filter(Some(mixed.clone()));
    assert_eq!(service.level_filter(), Some(mixed));

    service.logger("noisy").error(vec!["noisy-err-drop".into()]);
    service
        .logger("noisy::sub")
        .error(vec!["noisy-sub-drop".into()]);
    assert_eq!(service.sequence_number(), 1);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 1);

    service.logger("api").info(vec!["api-info-ok".into()]);
    service.flush();
    assert_eq!(service.sequence_number(), 2);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 2);
    assert_eq!(writer.take_string(), "[I] api api-info-ok\n");

    // 4. span_with_level(_, LoggerLevel::Off) returns a disabled span even under Debug.
    service.set_level_filter(LogLevelFilter::parse("debug"));
    let mut off_span = root.span_with_level("disabled.off", LoggerLevel::Off);
    off_span.record("k", "v");
    off_span.set_error();
    assert_eq!(off_span.elapsed_ms(), 0);
    off_span.finish();
    assert_eq!(service.sequence_number(), 2);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 2);
    assert!(writer.take_string().is_empty());

    // 5. Dynamic exporter (no shared_config) keeps DYNAMIC_MAX_LEVEL under global Off.
    struct DynamicErrorExporter(SharedWriter);
    impl Exporter for DynamicErrorExporter {
        fn config(&self) -> Result<ExporterConfig, LogError> {
            Ok(ExporterConfig::new().with_default_level(LoggerLevel::Error.as_u8()))
        }
        fn export(&self, message: &Message) -> ExportOutcome {
            use std::io::Write;
            let _ = writeln!(self.0.clone(), "dyn:{}", message.name);
            ExportOutcome::Delivered
        }
    }
    service.set_level_filter(LogLevelFilter::parse("off"));
    let dyn_writer = SharedWriter::default();
    let dyn_id = service.register_exporter(Arc::new(DynamicErrorExporter(dyn_writer.clone())));
    root.error(vec!["only-dynamic".into()]);
    service.flush();
    assert_eq!(dyn_writer.take_string(), "dyn:root\n");
    assert!(writer.take_string().is_empty());
    assert!(service.remove_exporter(dyn_id));

    // 6. clear_exporters drops Error logs in O(1) without sequence/clock increments.
    service.set_level_filter(None);
    assert_eq!(service.level_filter(), None);
    let sn_before = service.sequence_number();
    let clock_before = clock_calls.load(Ordering::SeqCst);
    service.clear_exporters();
    root.error(vec!["after-clear".into()]);
    assert_eq!(service.sequence_number(), sn_before);
    assert_eq!(clock_calls.load(Ordering::SeqCst), clock_before);
}

#[test]
fn sentinel_log_levels_254_and_255_are_rejected_in_parsers_and_human_deserializers() {
    // 1. parse_log_level accepts named levels (including "off") and 0..=253, rejects 254 and 255.
    assert_eq!(parse_log_level("off"), Some(LoggerLevel::Off.as_u8()));
    assert_eq!(parse_log_level(" OFF "), Some(LoggerLevel::Off.as_u8()));
    assert_eq!(parse_log_level("0"), Some(0));
    assert_eq!(parse_log_level("253"), Some(253));
    assert_eq!(parse_log_level("254"), None);
    assert_eq!(parse_log_level("255"), None);
    assert_eq!(parse_log_level("256"), None);
    assert_eq!(parse_log_level("-1"), None);

    // 2. LogLevelFilter::parse / parse_strict reject 254 and 255 while accepting 253 and off.
    let valid_filter = LogLevelFilter::parse_strict("253,muted=off,low=0").unwrap();
    assert_eq!(valid_filter.default_level(), Some(253));
    assert_eq!(
        valid_filter.resolve("muted"),
        Some(LoggerLevel::Off.as_u8())
    );
    assert_eq!(valid_filter.resolve("low"), Some(0));
    assert!(LogLevelFilter::parse("254").is_none());
    assert!(LogLevelFilter::parse("255").is_none());
    assert!(LogLevelFilter::parse("http=254").is_none());
    assert!(LogLevelFilter::parse("http=255").is_none());
    assert!("info,http=254".parse::<LogLevelFilter>().is_err());
    assert!("info,http=255".parse::<LogLevelFilter>().is_err());

    // 3. ExporterMeta JSON deserialization (LevelEntry) accepts 0..=253 and "off", rejects 254/255.
    let ok_meta: ExporterMeta =
        sonic_rs::from_str(r#"{"levels":{"default":0,"max":253,"str_max":"253","muted":"off"}}"#)
            .expect("valid ExporterMeta JSON");
    let levels = ok_meta.levels.as_ref().unwrap();
    assert_eq!(levels.get("default"), Some(&0));
    assert_eq!(levels.get("max"), Some(&253));
    assert_eq!(levels.get("str_max"), Some(&253));
    assert_eq!(levels.get("muted"), Some(&LoggerLevel::Off.as_u8()));

    for invalid_json in [
        r#"{"levels":{"default":254}}"#,
        r#"{"levels":{"default":255}}"#,
        r#"{"levels":{"default":"254"}}"#,
        r#"{"levels":{"default":"255"}}"#,
        r#"{"levels":{"default":-1}}"#,
        r#"{"levels":{"default":256}}"#,
    ] {
        assert!(
            sonic_rs::from_str::<ExporterMeta>(invalid_json).is_err(),
            "expected error for {invalid_json}"
        );
    }

    // 4. SamplingPolicy.min_level uses the same LevelEntry validation.
    let ok_sampling: SamplingPolicy =
        sonic_rs::from_str(r#"{"tick_ms":1000,"initial":1,"thereafter":2,"min_level":253}"#)
            .expect("valid SamplingPolicy with 253");
    assert_eq!(ok_sampling.min_level, Some(253));
    let off_sampling: SamplingPolicy =
        sonic_rs::from_str(r#"{"tick_ms":1000,"initial":1,"thereafter":2,"min_level":"off"}"#)
            .expect("valid SamplingPolicy with off");
    assert_eq!(off_sampling.min_level, Some(LoggerLevel::Off.as_u8()));
    for invalid_sampling in [
        r#"{"tick_ms":1000,"initial":1,"thereafter":2,"min_level":254}"#,
        r#"{"tick_ms":1000,"initial":1,"thereafter":2,"min_level":255}"#,
        r#"{"tick_ms":1000,"initial":1,"thereafter":2,"min_level":"254"}"#,
        r#"{"tick_ms":1000,"initial":1,"thereafter":2,"min_level":"255"}"#,
    ] {
        assert!(
            sonic_rs::from_str::<SamplingPolicy>(invalid_sampling).is_err(),
            "expected error for {invalid_sampling}"
        );
    }

    // 5. Binary postcard deserialization still decodes LoggerLevel::Off (255) without error.
    let bytes = postcard::to_allocvec(&ok_meta).expect("postcard encode ExporterMeta");
    let decoded: ExporterMeta =
        postcard::from_bytes(&bytes).expect("postcard decode ExporterMeta with Off");
    assert_eq!(decoded, ok_meta);
}

#[test]
fn silenced_logger_off_short_circuits_in_o1_and_preserves_exporter_override() {
    let clock_calls = Arc::new(AtomicUsize::new(0));
    let clock_clone = Arc::clone(&clock_calls);
    let service = LoggerService::with_clock(Arc::new(move || {
        clock_clone.fetch_add(1, Ordering::SeqCst);
        1_700_000_020_000
    }));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));
    service.set_level_filter(LogLevelFilter::parse("debug"));

    let default_writer = SharedWriter::default();
    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new(),
        default_writer.clone(),
    )));

    let silenced = service.logger_with_options("muted", Some(LoggerLevel::Off.as_u8()), None);
    silenced.error(vec!["muted-err".into()]);
    silenced.warn(vec!["muted-warn".into()]);
    silenced.info(vec!["muted-info".into()]);
    silenced.debug(vec!["muted-dbg".into()]);
    service.flush();
    assert_eq!(service.sequence_number(), 0);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 0);
    assert!(default_writer.take_string().is_empty());

    // Register an exporter with explicit meta.levels overriding muted=debug.
    let override_writer = SharedWriter::default();
    let override_id = service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new().with_level("muted", LoggerLevel::Debug.as_u8()),
        override_writer.clone(),
    )));

    silenced.debug(vec!["override-dbg".into()]);
    let other_silenced =
        service.logger_with_options("other_muted", Some(LoggerLevel::Off.as_u8()), None);
    other_silenced.error(vec!["still-muted".into()]);
    service.flush();
    assert_eq!(service.sequence_number(), 1);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 1);
    assert_eq!(override_writer.take_string(), "[D] muted override-dbg\n");
    assert!(default_writer.take_string().is_empty());

    // Removing the override exporter restores O(1) short-circuit with zero clock reads.
    assert!(service.remove_exporter(override_id));
    silenced.error(vec!["muted-again".into()]);
    service.flush();
    assert_eq!(service.sequence_number(), 1);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn disabled_error_logs_skip_redaction_expansion_and_sequence_allocation() {
    let clock_calls = Arc::new(AtomicUsize::new(0));
    let clock_clone = Arc::clone(&clock_calls);
    let service = LoggerService::with_clock(Arc::new(move || {
        clock_clone.fetch_add(1, Ordering::SeqCst);
        1_700_000_021_000
    }));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));
    service.set_level_filter(LogLevelFilter::parse("error"));
    service.set_redact(Some(RedactConfig::new(["cause.token"])));

    let make_nested_error = || {
        let mut inner = LogError::new("inner failure");
        inner
            .properties
            .insert("token".to_string(), LogValue::from("super-secret"));
        let mut outer = LogError::new("outer failure");
        outer.cause = Some(Box::new(inner));
        outer
    };

    // 1. Level-filtered Error value (debug under error filter) skips expansion & sn allocation.
    let logger = service.logger("errsvc");
    logger.debug(vec![LogValue::Error(make_nested_error())]);
    assert_eq!(service.sequence_number(), 0);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 0);
    assert!(service.buffer_snapshot().is_empty());

    // 2. Silenced logger (logger_level == Some(Off)) skips expansion & sn allocation even at Error.
    let silenced = service.logger_with_options("errsvc", Some(LoggerLevel::Off.as_u8()), None);
    silenced.error(vec![LogValue::Error(make_nested_error())]);
    assert_eq!(service.sequence_number(), 0);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 0);
    assert!(service.buffer_snapshot().is_empty());

    // 3. Enabled Error log still redacts and expands into both outer + inner records.
    logger.error(vec![LogValue::Error(make_nested_error())]);
    assert_eq!(service.sequence_number(), 2);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 2);
    let snapshot = service.buffer_snapshot();
    assert_eq!(snapshot.len(), 2);
    let inner_err = snapshot
        .iter()
        .find_map(|msg| match &msg.args[0] {
            LogValue::Error(err) if err.message == "inner failure" => Some(err),
            _ => None,
        })
        .expect("expanded inner error");
    assert_eq!(
        inner_err.properties.get("token"),
        Some(&LogValue::from(cordis_logger::DEFAULT_REDACT_CENSOR))
    );
}

#[test]
fn programmatic_level_254_is_clamped_and_does_not_trigger_dynamic_fallback() {
    let clock_calls = Arc::new(AtomicUsize::new(0));
    let clock_clone = Arc::clone(&clock_calls);
    let service = LoggerService::with_clock(Arc::new(move || {
        clock_clone.fetch_add(1, Ordering::SeqCst);
        1_700_000_022_000
    }));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));

    // 1. LogLevelFilter::with_default(254) must clamp static max_active to 253 (not DYNAMIC_MAX_LEVEL).
    service.set_level_filter(Some(LogLevelFilter::new().with_default(254)));

    // If 254 had collided with DYNAMIC_MAX_LEVEL, silenced logger's span would read the clock.
    let silenced = service.logger_with_options("muted", Some(LoggerLevel::Off.as_u8()), None);
    {
        let _guard = silenced.span("must.not.run");
    }
    silenced.error(vec!["muted-err".into()]);
    // Direct log at sentinel level 254 is also gated off by clamped max_active (253).
    service.log(
        LoggerType::Debug,
        254,
        vec!["sentinel-254".into()],
        "app",
        None,
        None,
    );
    assert_eq!(service.sequence_number(), 0);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 0);

    // Valid max numeric level 253 still passes.
    service.log(
        LoggerType::Debug,
        253,
        vec!["valid-253".into()],
        "app",
        None,
        None,
    );
    assert_eq!(service.sequence_number(), 1);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 1);

    // 2. ExporterConfig::with_level(..., 254) must also clamp without triggering DYNAMIC_MAX_LEVEL.
    service.set_level_filter(LogLevelFilter::parse("error"));
    let writer = SharedWriter::default();
    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new().with_level("custom", 254),
        writer.clone(),
    )));

    service.log(
        LoggerType::Debug,
        254,
        vec!["exp-sentinel-254".into()],
        "custom",
        None,
        None,
    );
    assert_eq!(service.sequence_number(), 1);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 1);

    service.log(
        LoggerType::Debug,
        253,
        vec!["exp-valid-253".into()],
        "custom",
        None,
        None,
    );
    service.flush();
    assert_eq!(service.sequence_number(), 2);
    assert_eq!(clock_calls.load(Ordering::SeqCst), 2);
    assert_eq!(writer.take_string(), "[D] custom exp-valid-253\n");
}
