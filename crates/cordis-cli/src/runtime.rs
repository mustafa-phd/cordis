use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use cordis_logger::{ConsoleExporter, ExporterConfig, LoggerLevel, LoggerService};

pub(crate) fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) fn build_logger(level: Option<u8>) -> LoggerService {
    let service = LoggerService::new();
    if let Some(console_id) = service.console_exporter_id() {
        service.remove_exporter(console_id);
    }
    let cfg = ExporterConfig::new().with_default_level(level.unwrap_or(LoggerLevel::Info.as_u8()));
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
        for level in [
            LoggerLevel::Error.as_u8(),
            LoggerLevel::Warn.as_u8(),
            LoggerLevel::Info.as_u8(),
            LoggerLevel::Debug.as_u8(),
        ] {
            let service = build_logger(Some(level));
            assert!(service.console_exporter_id().is_none());
            assert!(service.has_external_exporter());

            let logger = service.logger("runtime-test");
            logger.error(vec!["explicit level".into()]);
            assert_eq!(service.sequence_number(), 1);
            assert_eq!(service.buffer_snapshot().len(), 1);
        }

        let debug_service = build_logger(Some(LoggerLevel::Debug.as_u8()));
        let debug_logger = debug_service.logger("runtime-test");
        debug_logger.debug(vec!["debug enabled".into()]);
        assert_eq!(debug_service.sequence_number(), 1);
    }
}
