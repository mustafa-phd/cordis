use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use cordis_logger::{
    ConsoleExporter, ExporterConfig, FileExporter, FileExporterConfig, LogLevelFilter, LoggerLevel,
    LoggerService, OutputFormat, RotationPolicy,
};

use crate::config::WorkerConfig;

pub(crate) fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Builds a [`LoggerService`] honoring `config.log_level`, `config.log_format`, and (when
/// `enable_file_sink` is `true` and `config.log_file` is set) a rotating [`FileExporter`].
///
/// Only the single active runtime owner (worker in supervised mode, or in-process/dev runtime)
/// should pass `enable_file_sink = true` to avoid cross-process rotation races.
pub(crate) fn build_logger(
    config: &WorkerConfig,
    enable_file_sink: bool,
) -> std::io::Result<LoggerService> {
    let service = LoggerService::new();
    if let Some(console_id) = service.console_exporter_id() {
        service.remove_exporter(console_id);
    }

    let format = config.log_format.unwrap_or(OutputFormat::Pretty);
    let mut cfg = ExporterConfig::new()
        .with_default_level(LoggerLevel::Info.as_u8())
        .with_format(format);
    if let Some(raw) = config.log_level.as_deref() {
        if let Some(filter) = LogLevelFilter::parse(raw) {
            service.refresh_env_log_filter_from(|key| {
                (key == "CORDIS_LOG_LEVEL").then(|| raw.to_string())
            });
            cfg = cfg.with_level_filter(&filter);
        }
    } else {
        service.refresh_env_log_filter_from(|_| None);
    }

    service.register_exporter(Arc::new(ConsoleExporter::with_config(cfg.clone())));

    if enable_file_sink && let Some(log_file) = config.log_file.as_deref() {
        let rotation = match config.log_rotate.as_deref() {
            Some(raw) => RotationPolicy::parse(raw)
                .map_err(|msg| std::io::Error::new(std::io::ErrorKind::InvalidInput, msg))?,
            None => RotationPolicy::None,
        };
        let mut file_cfg = FileExporterConfig::new(log_file)
            .with_rotation(rotation)
            .with_exporter_config(cfg);
        if let Some(max_files) = config.log_max_files {
            file_cfg = file_cfg.with_max_files(max_files);
        }
        let file_exporter = FileExporter::new(file_cfg)?;
        service.register_exporter(Arc::new(file_exporter));
    }

    Ok(service)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let parsed: serde_json::Value =
            serde_json::from_str(contents.trim()).expect("valid NDJSON line");
        assert_eq!(parsed["name"], "worker");
        assert_eq!(parsed["msg"], "worker message");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
