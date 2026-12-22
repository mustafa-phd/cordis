//! Shared `.env` cascade loader for CLI commands (`check`, `doctor`, `config`, `run`, `dev`, `build`).
//!
//! Default cascades remain confined via `cordis_env::FsFileReader` + `try_resolve_env_files`;
//! explicit operator `--env-file` paths (including absolute paths and symlinked secret mounts)
//! use a regular-file, size-bounded native reader.

use std::cell::RefCell;
use std::collections::BTreeMap;

use cordis_env::{
    EnvConfig, EnvError, EnvMap, EnvParseDiagnostic, EnvValueSource, FileReader, LoadedEnv,
    load_env_from_files, try_resolve_env_files,
};

use crate::config::EnvLoadOptions;

#[derive(Debug, Clone, PartialEq)]
pub struct CliEnvResult {
    pub loaded: LoadedEnv,
    pub disabled: bool,
    pub mode: String,
    pub loaded_files: Vec<String>,
}

struct TrackingReader<'a> {
    inner: &'a dyn FileReader,
    files: RefCell<Vec<String>>,
}
impl FileReader for TrackingReader<'_> {
    fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
        let content = self.inner.read_to_string(path)?;
        self.files.borrow_mut().push(path.to_string());
        Ok(content)
    }
}

pub fn resolve_effective_mode(opts: &EnvLoadOptions, penv: &BTreeMap<String, String>) -> String {
    opts.mode
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .or_else(|| penv.get("NODE_ENV").map(String::as_str))
        .unwrap_or("development")
        .to_string()
}

pub fn build_env_config(opts: &EnvLoadOptions) -> EnvConfig {
    EnvConfig {
        mode: opts.mode.clone(),
        env_file_path: opts.env_files.clone(),
        ..EnvConfig::default()
    }
}

pub fn resolve_cli_env_files(
    opts: &EnvLoadOptions,
    penv: &BTreeMap<String, String>,
) -> Result<Vec<String>, EnvError> {
    if opts.env_files.is_empty() {
        return try_resolve_env_files(&build_env_config(opts), penv);
    }
    let mut out = Vec::with_capacity(opts.env_files.len());
    for raw in &opts.env_files {
        if raw.as_bytes().contains(&0) {
            return Err(EnvError::Config(
                "env_file_path must not contain NUL bytes".into(),
            ));
        }
        let t = raw.trim();
        if !t.is_empty() {
            out.push(t.to_string());
        }
    }
    if out.is_empty() {
        return Err(EnvError::Config(
            "env_file_path must contain at least one non-empty file path".into(),
        ));
    }
    Ok(out)
}

pub fn load_cli_env_with_reader(
    reader: &dyn FileReader,
    penv: &BTreeMap<String, String>,
    opts: &EnvLoadOptions,
) -> Result<CliEnvResult, EnvError> {
    let mode = resolve_effective_mode(opts, penv);
    if opts.no_env {
        let sources = penv
            .keys()
            .map(|k| (k.clone(), EnvValueSource::ProcessEnv))
            .collect();
        let loaded = LoadedEnv {
            env: EnvMap::new(penv.clone()),
            file_keys: Vec::new(),
            typed: BTreeMap::new(),
            diagnostics: Vec::new(),
            sources,
        };
        return Ok(CliEnvResult {
            loaded,
            disabled: true,
            mode,
            loaded_files: Vec::new(),
        });
    }
    let explicit = !opts.env_files.is_empty();
    let files = resolve_cli_env_files(opts, penv)?;
    let cfg = build_env_config(opts);
    let tracker = TrackingReader {
        inner: reader,
        files: RefCell::new(Vec::new()),
    };
    let loaded = load_env_from_files(&tracker, penv, &files, explicit, &cfg)?;
    Ok(CliEnvResult {
        loaded,
        disabled: false,
        mode,
        loaded_files: tracker.files.into_inner(),
    })
}

#[cfg(not(target_arch = "wasm32"))]
struct ExplicitCliEnvReader {
    base_dir: std::path::PathBuf,
    max_bytes: usize,
}
#[cfg(not(target_arch = "wasm32"))]
impl FileReader for ExplicitCliEnvReader {
    fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
        use std::io::{ErrorKind, Read};
        if path.as_bytes().contains(&0) {
            return Err(EnvError::Config(format!("{path}: path contains NUL byte")));
        }
        let p = std::path::Path::new(path);
        let full = if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.base_dir.join(p)
        };
        let disp = full.display();
        let map_err = |e: std::io::Error| match e.kind() {
            ErrorKind::NotFound => EnvError::NotFound(disp.to_string()),
            ErrorKind::PermissionDenied => EnvError::PermissionDenied(format!("{disp}: {e}")),
            _ => EnvError::Io(format!("{disp}: {e}")),
        };
        if !std::fs::metadata(&full).map_err(map_err)?.is_file() {
            return Err(EnvError::Io(format!("{disp}: not a regular file")));
        }
        let file = std::fs::File::open(&full).map_err(map_err)?;
        if !file.metadata().map_err(map_err)?.is_file() {
            return Err(EnvError::Io(format!("{disp}: not a regular file")));
        }
        let mut buf = Vec::new();
        file.take(self.max_bytes.saturating_add(1) as u64)
            .read_to_end(&mut buf)
            .map_err(map_err)?;
        if buf.len() > self.max_bytes {
            return Err(EnvError::Io(format!(
                "{disp}: exceeds max size ({} bytes)",
                self.max_bytes
            )));
        }
        String::from_utf8(buf).map_err(|e| EnvError::Io(format!("{disp}: {e}")))
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub fn resolve_env_base_dir(config_path: &str) -> std::path::PathBuf {
    std::path::Path::new(config_path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(
            || std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from(".")),
            std::path::Path::to_path_buf,
        )
}

#[cfg(not(target_arch = "wasm32"))]
pub fn load_cli_env_for_config(
    config_path: &str,
    opts: &EnvLoadOptions,
) -> Result<CliEnvResult, EnvError> {
    load_cli_env_for_config_with_process_env(config_path, opts, &std::env::vars().collect())
}

#[cfg(not(target_arch = "wasm32"))]
pub fn load_cli_env_for_config_with_process_env(
    config_path: &str,
    opts: &EnvLoadOptions,
    penv: &BTreeMap<String, String>,
) -> Result<CliEnvResult, EnvError> {
    let base_dir = resolve_env_base_dir(config_path);
    if !opts.env_files.is_empty() {
        let reader = ExplicitCliEnvReader {
            base_dir,
            max_bytes: cordis_env::DEFAULT_MAX_ENV_FILE_BYTES,
        };
        load_cli_env_with_reader(&reader, penv, opts)
    } else {
        load_cli_env_with_reader(&cordis_env::FsFileReader::new(base_dir), penv, opts)
    }
}

const DANGEROUS_ENV_PREFIXES: &[&str] = &[
    "LD_",
    "DYLD_",
    "RUSTC",
    "RUSTDOC",
    "CARGO_BUILD_",
    "CARGO_TARGET_",
    "CARGO_ENV_",
];

const DANGEROUS_ENV_EXACT: &[&str] = &[
    "PATH",
    "IFS",
    "ENV",
    "BASH_ENV",
    "ZDOTDIR",
    "GCONV_PATH",
    "LOCPATH",
    "HOSTALIASES",
    "RESOLV_HOST_CONF",
    "TMPDIR",
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_HOME",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "NODE_OPTIONS",
    "GOFLAGS",
    "CC",
    "CXX",
];

fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// Returns `true` if `key` is an invalid or security-sensitive environment variable name
/// (dynamic linker, path/shell/loader override, or compiler/runtime injection hook).
pub fn is_dangerous_env_key(key: &str) -> bool {
    if key.bytes().any(|b| b == b'=' || b == 0) {
        return true;
    }
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return true;
    }
    DANGEROUS_ENV_PREFIXES
        .iter()
        .any(|p| starts_with_ignore_ascii_case(trimmed, p))
        || DANGEROUS_ENV_EXACT
            .iter()
            .any(|e| trimmed.eq_ignore_ascii_case(e))
}

pub fn extra_env_pairs(loaded: &LoadedEnv) -> Vec<(String, String)> {
    loaded
        .file_keys
        .iter()
        .filter_map(|k| {
            if is_dangerous_env_key(k) {
                eprintln!("cordis warning: ignoring dangerous .env key `{k}`");
                return None;
            }
            loaded.env.get(k).map(|v| (k.clone(), v.to_string()))
        })
        .collect()
}

pub fn format_env_parse_warning(d: &EnvParseDiagnostic) -> String {
    let loc = d.file.as_deref().map_or_else(
        || format!("at line {}", d.line),
        |f| format!("in {f}:{}", d.line),
    );
    format!(
        "cordis warning: .env parse issue {loc} ({}): {}",
        d.kind, d.message
    )
}

pub fn report_env_parse_warnings(diagnostics: &[EnvParseDiagnostic]) {
    for d in diagnostics {
        eprintln!("{}", format_env_parse_warning(d));
    }
}
