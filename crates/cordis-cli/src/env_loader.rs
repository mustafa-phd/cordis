//! Shared `.env` cascade loader for CLI commands (`check`, `doctor`, and `run`).
//!
//! Uses `cordis-env` to load `.env`, `.env.local`, `.env.<mode>`, and `.env.<mode>.local`
//! from the configuration file's parent directory (or CWD) while preserving process
//! environment precedence.

use std::cell::RefCell;
use std::collections::BTreeMap;

use cordis_env::{
    EnvConfig, EnvError, EnvMap, EnvParseDiagnostic, EnvValueSource, FileReader, LoadedEnv,
    load_env_with_config,
};

use crate::config::EnvLoadOptions;

/// Result of resolving and loading the CLI `.env` cascade.
#[derive(Debug, Clone, PartialEq)]
pub struct CliEnvResult {
    /// Loaded environment map, file keys, diagnostics, and winning provenance sources.
    pub loaded: LoadedEnv,
    /// True when `--no-env` was passed and `.env` discovery was skipped.
    pub disabled: bool,
    /// Effective environment mode (`--mode`, `NODE_ENV`, or `"development"`).
    pub mode: String,
    /// Ordered list of `.env` files that existed and were loaded.
    pub loaded_files: Vec<String>,
}

struct TrackingReader<'a> {
    inner: &'a dyn FileReader,
    loaded_files: RefCell<Vec<String>>,
}

impl<'a> TrackingReader<'a> {
    fn new(inner: &'a dyn FileReader) -> Self {
        Self {
            inner,
            loaded_files: RefCell::new(Vec::new()),
        }
    }

    fn into_loaded_files(self) -> Vec<String> {
        self.loaded_files.into_inner()
    }
}

impl FileReader for TrackingReader<'_> {
    fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
        let content = self.inner.read_to_string(path)?;
        self.loaded_files.borrow_mut().push(path.to_string());
        Ok(content)
    }
}

/// Resolves the effective `.env` mode (`options.mode`, then `process_env["NODE_ENV"]`, else `"development"`).
pub fn resolve_effective_mode(
    options: &EnvLoadOptions,
    process_env: &BTreeMap<String, String>,
) -> String {
    options
        .mode
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .or_else(|| process_env.get("NODE_ENV").map(String::as_str))
        .unwrap_or("development")
        .to_string()
}

/// Builds a [`cordis_env::EnvConfig`] from [`EnvLoadOptions`].
pub fn build_env_config(options: &EnvLoadOptions) -> EnvConfig {
    EnvConfig {
        mode: options.mode.clone(),
        env_file_path: options.env_files.clone(),
        ..EnvConfig::default()
    }
}

/// Loads the `.env` cascade using `reader` and merges it beneath `process_env`.
///
/// When `options.no_env` is `true`, skips all `.env` file reads and returns only `process_env`.
pub fn load_cli_env_with_reader(
    reader: &dyn FileReader,
    process_env: &BTreeMap<String, String>,
    options: &EnvLoadOptions,
) -> Result<CliEnvResult, EnvError> {
    let mode = resolve_effective_mode(options, process_env);
    if options.no_env {
        let sources = process_env
            .keys()
            .map(|k| (k.clone(), EnvValueSource::ProcessEnv))
            .collect();
        return Ok(CliEnvResult {
            loaded: LoadedEnv {
                env: EnvMap::new(process_env.clone()),
                file_keys: Vec::new(),
                typed: BTreeMap::new(),
                diagnostics: Vec::new(),
                sources,
            },
            disabled: true,
            mode,
            loaded_files: Vec::new(),
        });
    }

    let config = build_env_config(options);
    let tracker = TrackingReader::new(reader);
    let loaded = load_env_with_config(&tracker, process_env, &config)?;
    let loaded_files = tracker.into_loaded_files();

    Ok(CliEnvResult {
        loaded,
        disabled: false,
        mode,
        loaded_files,
    })
}

/// Resolves the base directory for `.env` cascade lookup from a config path
/// (the config file's parent directory, falling back to CWD when none exists).
#[cfg(not(target_arch = "wasm32"))]
pub fn resolve_env_base_dir(config_path: &str) -> std::path::PathBuf {
    let path = std::path::Path::new(config_path);
    match path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(parent) => parent.to_path_buf(),
        None => std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from(".")),
    }
}

/// Loads the `.env` cascade from the parent directory of `config_path` (or CWD)
/// using `FsFileReader` and the current process environment.
#[cfg(not(target_arch = "wasm32"))]
pub fn load_cli_env_for_config(
    config_path: &str,
    options: &EnvLoadOptions,
) -> Result<CliEnvResult, EnvError> {
    let process_env: BTreeMap<String, String> = std::env::vars().collect();
    load_cli_env_for_config_with_process_env(config_path, options, &process_env)
}

/// Loads the `.env` cascade from the parent directory of `config_path` (or CWD)
/// using `FsFileReader` and an explicit `process_env` map (useful for deterministic tests).
#[cfg(not(target_arch = "wasm32"))]
pub fn load_cli_env_for_config_with_process_env(
    config_path: &str,
    options: &EnvLoadOptions,
    process_env: &BTreeMap<String, String>,
) -> Result<CliEnvResult, EnvError> {
    let base_dir = resolve_env_base_dir(config_path);
    let reader = cordis_env::FsFileReader::new(base_dir);
    load_cli_env_with_reader(&reader, process_env, options)
}

/// Extracts resolved `(key, value)` pairs for keys loaded from `.env` files so a supervisor
/// can pass them via `WorkerLaunchSpec::extra_env` (process env values take precedence).
pub fn extra_env_pairs(loaded: &LoadedEnv) -> Vec<(String, String)> {
    let mut pairs = Vec::with_capacity(loaded.file_keys.len());
    for key in &loaded.file_keys {
        if let Some(value) = loaded.env.get(key) {
            pairs.push((key.clone(), value.to_string()));
        }
    }
    pairs
}

/// Formats a single [`EnvParseDiagnostic`] into a concise, secret-safe warning line.
///
/// Includes file path (when known), 1-based line number, diagnostic kind, and message,
/// without ever printing raw `.env` variable values.
pub fn format_env_parse_warning(diag: &EnvParseDiagnostic) -> String {
    match &diag.file {
        Some(file) => format!(
            "cordis warning: .env parse issue in {file}:{} ({}): {}",
            diag.line, diag.kind, diag.message
        ),
        None => format!(
            "cordis warning: .env parse issue at line {} ({}): {}",
            diag.line, diag.kind, diag.message
        ),
    }
}

/// Formats all [`EnvParseDiagnostic`] items into concise, secret-safe warning lines.
pub fn format_env_parse_warnings(diagnostics: &[EnvParseDiagnostic]) -> Vec<String> {
    diagnostics.iter().map(format_env_parse_warning).collect()
}

/// Writes formatted `.env` parse warnings to `writer` (never printing raw secret values).
pub fn report_env_parse_warnings_to(
    diagnostics: &[EnvParseDiagnostic],
    writer: &mut dyn std::io::Write,
) {
    for diag in diagnostics {
        let _ = writeln!(writer, "{}", format_env_parse_warning(diag));
    }
}

/// Writes formatted `.env` parse warnings to `stderr` (never printing raw secret values).
pub fn report_env_parse_warnings(diagnostics: &[EnvParseDiagnostic]) {
    if diagnostics.is_empty() {
        return;
    }
    report_env_parse_warnings_to(diagnostics, &mut std::io::stderr());
}
