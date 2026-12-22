use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use cordis_logger::{
    ConsoleExporter, ExporterConfig, FileExporter, FileExporterConfig, LogLevelFilter, LoggerLevel,
    LoggerService, OutputFormat, RotationPolicy,
};

use crate::config::WorkerConfig;

#[doc(hidden)]
pub fn now_epoch_ms() -> u64 {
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
#[doc(hidden)]
pub fn build_logger(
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
