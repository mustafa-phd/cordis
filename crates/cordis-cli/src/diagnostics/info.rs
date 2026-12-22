use cordis_logger::{LogLevelFilter, LoggerLevel};
use serde::Serialize;

use super::WASM_POLICY_STATUS;
use crate::cli::{CORDIS_VERSION, InfoOptions, resolve_env_log_filter_spec};

// ---------------------------------------------------------------------------
// `cordis info`
// ---------------------------------------------------------------------------

/// Structured runtime and environment summary produced by `cordis info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InfoReport {
    pub version: String,
    pub os: String,
    pub arch: String,
    pub plugin_policy: String,
    pub log_level: String,
    pub working_dir: String,
    pub config_path: String,
}

fn format_scalar_level(level: u8) -> String {
    if level == LoggerLevel::Off.as_u8() {
        "off".to_string()
    } else if level == LoggerLevel::Error.as_u8() {
        "error".to_string()
    } else if level == LoggerLevel::Warn.as_u8() {
        "warn".to_string()
    } else if level == LoggerLevel::Info.as_u8() {
        "info".to_string()
    } else if level == LoggerLevel::Debug.as_u8() {
        "debug".to_string()
    } else {
        format!("level({level})")
    }
}

/// Formats a scalar log level or per-namespace filter directive into a canonical string.
pub fn format_log_level(level: Option<&str>) -> String {
    let Some(raw) = level.map(str::trim).filter(|s| !s.is_empty()) else {
        return "info (default)".to_string();
    };
    match LogLevelFilter::parse(raw) {
        Some(filter) => {
            let mut parts = Vec::new();
            if let Some(default) = filter.default_level() {
                parts.push(format_scalar_level(default));
            }
            let mut targets: Vec<(&str, u8)> = filter.targets().collect();
            targets.sort_by(|a, b| a.0.cmp(b.0));
            for (target, lvl) in targets {
                parts.push(format!("{target}={}", format_scalar_level(lvl)));
            }
            if parts.is_empty() {
                "info (default)".to_string()
            } else {
                parts.join(",")
            }
        }
        None => raw.to_string(),
    }
}

/// Collects environment and configuration summary for `cordis info` without printing
/// any raw environment variable values.
pub fn collect_info(options: &InfoOptions) -> InfoReport {
    let resolved_level = options.log_level.clone().or_else(|| {
        #[cfg(not(target_arch = "wasm32"))]
        {
            if let Ok(env_res) =
                crate::env_loader::load_cli_env_for_config(&options.config_path, &options.env)
            {
                let map = env_res.loaded.env.as_map();
                for key in ["CORDIS_LOG_LEVEL", "LOG_LEVEL"] {
                    if let Some(raw) = map.get(key) {
                        let trimmed = raw.trim();
                        if LogLevelFilter::parse(trimmed).is_some() {
                            return Some(trimmed.to_string());
                        }
                    }
                }
            }
        }
        resolve_env_log_filter_spec()
    });

    #[cfg(not(target_arch = "wasm32"))]
    let (working_dir, config_path) = {
        let cwd = std::env::current_dir().ok();
        let cwd_str = cwd
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "<unknown>".to_string());
        let cfg_path = std::path::Path::new(&options.config_path);
        let resolved_cfg = if cfg_path.is_absolute() {
            cfg_path.display().to_string()
        } else if let Some(ref base) = cwd {
            let trimmed = cfg_path.strip_prefix(".").unwrap_or(cfg_path);
            base.join(trimmed).display().to_string()
        } else {
            options.config_path.clone()
        };
        (cwd_str, resolved_cfg)
    };

    #[cfg(target_arch = "wasm32")]
    let (working_dir, config_path) = (
        "<unavailable on wasm32>".to_string(),
        options.config_path.clone(),
    );

    InfoReport {
        version: CORDIS_VERSION.to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        plugin_policy: WASM_POLICY_STATUS.to_string(),
        log_level: format_log_level(resolved_level.as_deref()),
        working_dir,
        config_path,
    }
}

/// Renders an [`InfoReport`] as a clean, copy-pasteable plain-text block.
pub fn format_info(report: &InfoReport) -> String {
    format!(
        "Cordis Environment Info\n\
         -----------------------\n\
         Cordis Version : {}\n\
         OS             : {}\n\
         Architecture   : {}\n\
         Plugin Policy  : {}\n\
         Log Level      : {}\n\
         Working Dir    : {}\n\
         Config Path    : {}",
        report.version,
        report.os,
        report.arch,
        report.plugin_policy,
        report.log_level,
        report.working_dir,
        report.config_path,
    )
}

/// Serializes a diagnostic report as compact JSON via `sonic-rs`.
#[cfg(not(target_arch = "wasm32"))]
pub fn format_report_json<T: Serialize>(report: &T) -> Result<String, sonic_rs::Error> {
    sonic_rs::to_string(report)
}
