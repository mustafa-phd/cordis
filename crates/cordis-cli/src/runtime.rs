use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use cordis_logger::{ConsoleExporter, ExporterConfig, LogLevelFilter, LoggerLevel, LoggerService};

pub(crate) fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) fn build_logger(spec: Option<&str>) -> LoggerService {
    let service = LoggerService::new();
    if let Some(console_id) = service.console_exporter_id() {
        service.remove_exporter(console_id);
    }
    let mut cfg = ExporterConfig::new().with_default_level(LoggerLevel::Info.as_u8());
    if let Some(raw) = spec {
        if let Some(filter) = LogLevelFilter::parse(raw) {
            service.refresh_env_log_filter_from(|key| {
                (key == "CORDIS_LOG_LEVEL").then(|| raw.to_string())
            });
            cfg = cfg.with_level_filter(&filter);
        }
    } else {
        service.refresh_env_log_filter_from(|_| None);
    }
    service.register_exporter(Arc::new(ConsoleExporter::with_config(cfg)));
    service
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn now_epoch_ms_returns_positive_timestamp() {
        assert!(now_epoch_ms() > 0);
    }

    #[test]
    fn build_logger_defaults_to_info_and_replaces_console_exporter() {
        let service = build_logger(None);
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
            let service = build_logger(Some(level));
            assert!(service.console_exporter_id().is_none());
            assert!(service.has_external_exporter());

            let logger = service.logger("runtime-test");
            logger.error(vec!["explicit level".into()]);
            assert_eq!(service.sequence_number(), 1);
            assert_eq!(service.buffer_snapshot().len(), 1);
        }

        let debug_service = build_logger(Some("debug"));
        let debug_logger = debug_service.logger("runtime-test");
        debug_logger.debug(vec!["debug enabled".into()]);
        assert_eq!(debug_service.sequence_number(), 1);
    }

    #[test]
    fn build_logger_applies_per_namespace_filter_directives() {
        let service = build_logger(Some("info,http=debug,http:client=warn,db::pool=error"));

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
}
