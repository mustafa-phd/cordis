use cordis_cli::WorkerConfig;
use cordis_cli::runtime::{build_logger, now_epoch_ms};
use cordis_logger::OutputFormat;

fn cfg_with_level(level: Option<&str>) -> WorkerConfig {
    WorkerConfig {
        log_level: level.map(ToString::to_string),
        ..WorkerConfig::default()
    }
}

#[test]
fn now_epoch_ms_returns_positive_timestamp() {
    assert!(now_epoch_ms() > 0);
}

#[test]
fn build_logger_defaults_to_info_and_replaces_console_exporter() {
    let service = build_logger(&cfg_with_level(None), false).unwrap();
    assert!(service.console_exporter_id().is_none());
    assert!(service.has_external_exporter());

    let logger = service.logger("runtime-test");
    logger.debug(vec!["filtered below default info".into()]);
    assert_eq!(service.sequence_number(), 0);

    logger.info(vec!["default info level".into()]);
    assert_eq!(service.sequence_number(), 1);
    assert_eq!(service.buffer_snapshot().len(), 1);
}

#[test]
fn build_logger_accepts_explicit_levels() {
    for level in ["error", "warn", "info", "debug", "0", "1", "2", "3"] {
        let service = build_logger(&cfg_with_level(Some(level)), false).unwrap();
        assert!(service.console_exporter_id().is_none());
        assert!(service.has_external_exporter());

        let logger = service.logger("runtime-test");
        logger.error(vec!["explicit level".into()]);
        assert_eq!(service.sequence_number(), 1);
        assert_eq!(service.buffer_snapshot().len(), 1);
    }

    let debug_service = build_logger(&cfg_with_level(Some("debug")), false).unwrap();
    let debug_logger = debug_service.logger("runtime-test");
    debug_logger.debug(vec!["debug enabled".into()]);
    assert_eq!(debug_service.sequence_number(), 1);
}

#[test]
fn build_logger_applies_per_namespace_filter_directives() {
    let service = build_logger(
        &cfg_with_level(Some("info,http=debug,http:client=warn,db::pool=error")),
        false,
    )
    .unwrap();

    let http_server = service.logger("http:server");
    http_server.debug(vec!["http server debug allowed".into()]);
    assert_eq!(service.sequence_number(), 1);

    let http_client = service.logger("http:client");
    http_client.debug(vec!["http client debug suppressed".into()]);
    http_client.info(vec!["http client info suppressed".into()]);
    assert_eq!(service.sequence_number(), 1);
    http_client.warn(vec!["http client warn allowed".into()]);
    assert_eq!(service.sequence_number(), 2);

    let db_pool = service.logger("db::pool::conn");
    db_pool.warn(vec!["db pool warn suppressed".into()]);
    assert_eq!(service.sequence_number(), 2);
    db_pool.error(vec!["db pool error allowed".into()]);
    assert_eq!(service.sequence_number(), 3);

    let other = service.logger("other");
    other.debug(vec!["default info suppresses debug".into()]);
    assert_eq!(service.sequence_number(), 3);
    other.info(vec!["default info allows info".into()]);
    assert_eq!(service.sequence_number(), 4);
}

#[test]
fn build_logger_respects_enable_file_sink_ownership_flag() {
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("cordis-runtime-logger-test-{pid}"));
    let _ = std::fs::remove_dir_all(&dir);
    let log_path = dir.join("owned.ndjson");

    let cfg = WorkerConfig {
        log_format: Some(OutputFormat::Json),
        log_file: Some(log_path.to_string_lossy().into_owned()),
        log_rotate: Some("size:1mb".to_string()),
        log_max_files: Some(3),
        ..WorkerConfig::default()
    };

    // Supervisor path: enable_file_sink = false must NOT create or touch the log file.
    let sup_service = build_logger(&cfg, false).unwrap();
    sup_service
        .logger("daemon")
        .info(vec!["supervisor message".into()]);
    sup_service.flush();
    assert!(
        !log_path.exists(),
        "supervisor must not create or write log file when enable_file_sink is false"
    );

    // Worker / in-process path: enable_file_sink = true writes NDJSON to the file.
    let worker_service = build_logger(&cfg, true).unwrap();
    worker_service
        .logger("worker")
        .info(vec!["worker message".into()]);
    worker_service.flush();
    drop(worker_service);

    let contents = std::fs::read_to_string(&log_path).expect("worker log file readable");
    let parsed: sonic_rs::Value = sonic_rs::from_str(contents.trim()).expect("valid NDJSON line");
    assert_eq!(parsed["name"], "worker");
    assert_eq!(parsed["msg"], "worker message");

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn private_socket_dir_and_listener_modes_and_cleanup() {
    use cordis_cli::supervisor::{bind_unix_listener, create_private_socket_dir};
    use std::os::unix::fs::PermissionsExt;

    let guard = create_private_socket_dir().expect("private socket dir");
    let dir = guard.dir().to_path_buf();
    let sock = guard.socket_path().to_path_buf();

    assert!(sock.to_string_lossy().len() < 104);
    let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);

    let listener = bind_unix_listener(&sock).expect("bind unix listener");
    let sock_mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(sock_mode, 0o600);

    drop(listener);
    drop(guard);
    assert!(!sock.exists());
    assert!(!dir.exists());
}

#[test]
fn private_socket_dir_names_have_expected_format_uniqueness_and_entropy_distribution() {
    use cordis_cli::supervisor::create_private_socket_dir;
    use std::collections::HashSet;

    const SAMPLES: usize = 64;
    let mut guards = Vec::with_capacity(SAMPLES);
    let mut paths = Vec::with_capacity(SAMPLES);
    let mut suffixes = HashSet::with_capacity(SAMPLES);
    let mut nibble_counts = [0usize; 16];
    let mut ones = 0u32;

    for _ in 0..SAMPLES {
        let guard = create_private_socket_dir().expect("private socket dir");
        let dir = guard.dir().to_path_buf();
        assert!(dir.is_dir(), "expected created socket dir to exist");

        let name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .expect("UTF-8 socket dir name");
        let suffix = name
            .strip_prefix("cordis-")
            .expect("socket dir must start with cordis-");
        assert_eq!(suffix.len(), 16, "expected 16-char lowercase hex suffix");
        for b in suffix.bytes() {
            let nibble = match b {
                b'0'..=b'9' => (b - b'0') as usize,
                b'a'..=b'f' => (b - b'a' + 10) as usize,
                other => {
                    panic!("unexpected non-lowercase-hex byte in socket dir suffix: {other:#x}")
                }
            };
            nibble_counts[nibble] += 1;
            ones += (nibble as u8).count_ones();
        }
        assert!(
            suffixes.insert(suffix.to_owned()),
            "duplicate socket dir suffix generated"
        );
        paths.push(dir);
        guards.push(guard);
    }

    assert_eq!(suffixes.len(), SAMPLES);
    for (nibble, &count) in nibble_counts.iter().enumerate() {
        assert!(
            count > 0,
            "expected all 16 hex digits to appear across {SAMPLES} socket dirs, missing {nibble:x}"
        );
    }
    let total_bits = (SAMPLES * 8 * 8) as u32;
    assert!(
        (total_bits * 35 / 100..=total_bits * 65 / 100).contains(&ones),
        "unexpected bit balance across {SAMPLES} socket dirs: {ones}/{total_bits} ones"
    );

    drop(guards);
    for path in paths {
        assert!(
            !path.exists(),
            "expected SocketGuard drop to remove {}",
            path.display()
        );
    }
}
