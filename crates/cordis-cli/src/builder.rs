//! Async WASM plugin build runner and O(1) zero-regex source watch coordinator for
//! `cordis build` and `cordis dev`.
//!
//! Native-only (`#[cfg(not(target_arch = "wasm32"))]`) so `cordis-cli` continues to
//! compile cleanly for `wasm32-unknown-unknown`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use cordis_config_core::{interpolate_env, parse_yaml};
use cordis_core::integrity::{MlDsa65Keypair, MlDsa65PublicKey, MlDsa65SecretKey};
use cordis_fs::{Fs, GlobMatcher, PathInput, WatchFilter, WatchOptions, Watcher};
use cordis_logger::Logger;
use cordis_wasm_host::WasmSignatureEnvelope;
use futures_util::stream::{self, StreamExt};
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use url::Url;

use crate::cli::{BuildOptions, DevOptions};
use crate::config::{
    DEFAULT_WASM_BUILD_TARGET, PluginBuildConfig, PluginBuildConfigError, PluginPolicyError,
    extract_plugin_builds, validate_wasm_plugin_path,
};
use crate::diagnostics::WASM_MAGIC_HEADER;
use crate::integrity_cli::load_secret_key;
use crate::runtime::build_logger;
use crate::worker::{NativeRuntime, wait_for_termination_signal};

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Execution options shared by `cordis build` and `cordis dev`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildRunOptions {
    /// Build with `--release` profile when using the default `cargo build` invocation.
    pub release: bool,
    /// Target triple for default `cargo build` invocations (defaults to `wasm32-wasip2`).
    pub target: String,
    /// Maximum number of independent plugins to compile concurrently.
    pub jobs: Option<usize>,
    /// Additional glob/path ignore patterns applied across all watched plugin roots.
    pub watch_ignore: Vec<String>,
    /// Additional file extensions applied across all watched plugin roots.
    pub watch_extensions: Vec<String>,
}

impl Default for BuildRunOptions {
    fn default() -> Self {
        Self {
            release: false,
            target: DEFAULT_WASM_BUILD_TARGET.to_string(),
            jobs: None,
            watch_ignore: Vec::new(),
            watch_extensions: Vec::new(),
        }
    }
}

/// Resolved, validated plugin build specification ready for execution and source watching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPluginBuild {
    /// Human-readable plugin identifier.
    pub id: String,
    /// Canonical (best-effort) plugin source directory.
    pub source_dir: PathBuf,
    /// Additional configured watch targets (files or directories, resolved to absolute paths).
    pub watch_targets: Vec<PathBuf>,
    /// Extra relative POSIX paths under `source_dir` explicitly allowed by the zero-regex watch filter.
    pub extra_watch_rel_paths: HashSet<String>,
    /// Merged ignore glob patterns (config + CLI) excluded from source watching.
    pub watch_ignore: Vec<String>,
    /// Normalized lowercase file extensions (without leading `.`) that trigger rebuilds in O(1).
    pub watch_extensions: HashSet<String>,
    /// Destination `.wasm` artifact path (strictly validated).
    pub output_path: PathBuf,
    /// Optional intermediate `.wasm` artifact path produced by the build command.
    pub artifact_path: Option<PathBuf>,
    /// Explicit argument vector passed directly to `tokio::process::Command` (never a shell).
    pub command_argv: Vec<String>,
    /// Whether `command_argv` was synthesized as the default `cargo build` command.
    pub uses_default_cargo: bool,
    /// Active target triple for default Cargo output discovery.
    pub target: String,
    /// Whether release profile is active for default Cargo output discovery.
    pub release: bool,
}

/// Error produced while loading, validating, or executing a plugin build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildError {
    Io(String),
    Config(String),
    Policy(PluginPolicyError),
    Spawn {
        plugin_id: String,
        program: String,
        message: String,
    },
    CompileFailed {
        plugin_id: String,
        exit_code: Option<i32>,
        stdout: String,
        stderr: String,
    },
    InvalidArtifact {
        plugin_id: String,
        path: PathBuf,
        reason: String,
    },
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => f.write_str(msg),
            Self::Config(msg) => f.write_str(msg),
            Self::Policy(err) => write!(f, "{err}"),
            Self::Spawn {
                plugin_id,
                program,
                message,
            } => write!(
                f,
                "failed to spawn build command {:?} for plugin {:?}: {}",
                program, plugin_id, message
            ),
            Self::CompileFailed {
                plugin_id,
                exit_code,
                stdout,
                stderr,
            } => {
                match exit_code {
                    Some(code) => write!(
                        f,
                        "build failed for plugin {:?} (exit code {code})",
                        plugin_id
                    )?,
                    None => write!(f, "build terminated by signal for plugin {:?}", plugin_id)?,
                }
                let stderr_trim = stderr.trim();
                let stdout_trim = stdout.trim();
                if !stderr_trim.is_empty() {
                    write!(f, "\n{stderr_trim}")?;
                } else if !stdout_trim.is_empty() {
                    write!(f, "\n{stdout_trim}")?;
                }
                Ok(())
            }
            Self::InvalidArtifact {
                plugin_id,
                path,
                reason,
            } => write!(
                f,
                "invalid WASM artifact for plugin {:?} at {}: {}",
                plugin_id,
                path.display(),
                reason
            ),
        }
    }
}

impl std::error::Error for BuildError {}

impl From<PluginPolicyError> for BuildError {
    fn from(err: PluginPolicyError) -> Self {
        Self::Policy(err)
    }
}

impl From<PluginBuildConfigError> for BuildError {
    fn from(err: PluginBuildConfigError) -> Self {
        match err {
            PluginBuildConfigError::Policy(policy) => Self::Policy(policy),
            PluginBuildConfigError::InvalidField { .. } => Self::Config(err.to_string()),
        }
    }
}

/// Successful single-plugin build outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginBuildSuccess {
    pub plugin_id: String,
    pub output_path: PathBuf,
    pub duration: Duration,
    pub bytes_written: usize,
}

/// Result of building a single plugin.
pub type PluginBuildOutcome = Result<PluginBuildSuccess, BuildError>;

/// Summary returned by [`build_all_plugins`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildSummary {
    pub results: Vec<PluginBuildOutcome>,
}

impl BuildSummary {
    pub fn is_ok(&self) -> bool {
        self.results.iter().all(Result::is_ok)
    }

    pub fn succeeded_count(&self) -> usize {
        self.results.iter().filter(|r| r.is_ok()).count()
    }

    pub fn failed_count(&self) -> usize {
        self.results.iter().filter(|r| r.is_err()).count()
    }
}

/// Resolves a list of [`PluginBuildConfig`] entries relative to `base_dir` and validates
/// every output/artifact path against the strict WASM-only policy before any subprocess spawns.
pub fn resolve_plugin_builds(
    configs: &[PluginBuildConfig],
    base_dir: &Path,
    options: &BuildRunOptions,
) -> Result<Vec<ResolvedPluginBuild>, BuildError> {
    let mut resolved = Vec::with_capacity(configs.len());
    let mut seen_ids = HashSet::with_capacity(configs.len());

    for (idx, cfg) in configs.iter().enumerate() {
        cfg.validate()?;

        let raw_source = resolve_relative_path(base_dir, Path::new(cfg.source.trim()));
        let source_dir = canonicalize_best_effort(&raw_source);

        let output_path = resolve_relative_path(base_dir, Path::new(cfg.output.trim()));
        // Re-validate resolved output path string against WASM-only policy.
        validate_wasm_plugin_path(&output_path.to_string_lossy())?;

        let artifact_path = match &cfg.artifact {
            Some(art) => {
                let p = resolve_relative_path(&source_dir, Path::new(art.trim()));
                validate_wasm_plugin_path(&p.to_string_lossy())?;
                Some(p)
            }
            None => None,
        };

        let base_id = cfg
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                output_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .map(ToString::to_string)
            })
            .or_else(|| {
                source_dir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(ToString::to_string)
            })
            .unwrap_or_else(|| format!("plugin-{idx}"));

        let id = if seen_ids.insert(base_id.clone()) {
            base_id
        } else {
            let unique = format!("{base_id}-{idx}");
            seen_ids.insert(unique.clone());
            unique
        };

        let mut watch_targets = Vec::with_capacity(cfg.watch.len());
        let mut extra_watch_rel_paths = HashSet::new();
        for watch_entry in &cfg.watch {
            let trimmed = watch_entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            let target_path =
                canonicalize_best_effort(&resolve_relative_path(&source_dir, Path::new(trimmed)));
            if let Ok(rel) = target_path.strip_prefix(&source_dir)
                && let Some(posix) = to_posix_relative(rel)
            {
                extra_watch_rel_paths.insert(posix);
            } else {
                watch_targets.push(target_path);
            }
        }

        let mut watch_ignore =
            Vec::with_capacity(cfg.watch_ignore.len() + options.watch_ignore.len());
        for pattern in cfg.watch_ignore.iter().chain(&options.watch_ignore) {
            let trimmed = pattern.trim();
            if !trimmed.is_empty() && !watch_ignore.iter().any(|existing| existing == trimmed) {
                watch_ignore.push(trimmed.to_string());
            }
        }

        let mut watch_extensions =
            HashSet::with_capacity(cfg.watch_extensions.len() + options.watch_extensions.len());
        for ext in cfg.watch_extensions.iter().chain(&options.watch_extensions) {
            if let Some(normalized) = normalize_watch_extension(ext) {
                watch_extensions.insert(normalized);
            }
        }

        let (command_argv, uses_default_cargo) = if cfg.build.is_empty() {
            let mut argv = vec![
                "cargo".to_string(),
                "build".to_string(),
                "--target".to_string(),
                options.target.clone(),
            ];
            if options.release {
                argv.push("--release".to_string());
            }
            (argv, true)
        } else {
            (cfg.build.clone(), false)
        };

        resolved.push(ResolvedPluginBuild {
            id,
            source_dir,
            watch_targets,
            extra_watch_rel_paths,
            watch_ignore,
            watch_extensions,
            output_path,
            artifact_path,
            command_argv,
            uses_default_cargo,
            target: options.target.clone(),
            release: options.release,
        });
    }

    Ok(resolved)
}

/// Reads and interpolates a Cordis YAML config file, extracting and resolving all declared
/// plugin build configurations (plus any `extra_builds` from `WorkerConfig`).
pub fn load_plugin_builds_from_file(
    config_path: &Path,
    env_map: &BTreeMap<String, String>,
    extra_builds: &[PluginBuildConfig],
    options: &BuildRunOptions,
) -> Result<Vec<ResolvedPluginBuild>, BuildError> {
    let content = std::fs::read_to_string(config_path).map_err(|err| {
        BuildError::Io(format!(
            "failed to read config file {}: {err}",
            config_path.display()
        ))
    })?;

    let doc = parse_yaml(&content);
    if !doc.errors.is_empty() {
        let messages: Vec<String> = doc
            .errors
            .iter()
            .map(|e| {
                let (line, col) = doc.lines.line_pos(e.range.start);
                format!("line {line}, col {col}: {}", e.message)
            })
            .collect();
        return Err(BuildError::Config(format!(
            "YAML syntax error in {}: {}",
            config_path.display(),
            messages.join("; ")
        )));
    }

    let interpolated = interpolate_env(&doc.value, env_map, &[]);
    let mut declared = extract_plugin_builds(&interpolated.value)?;
    declared.extend(extra_builds.iter().cloned());

    let base_dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));

    resolve_plugin_builds(&declared, &base_dir, options)
}

/// Validates and atomically writes `bytes` to `dest` (`.wasm` only, `\0asm` header required).
///
/// Writes to a `.cordis-<12 hex>.tmp` staging file in `dest`'s parent directory (automatically
/// ignored by `cordis-fs` watchers) and atomically renames it into place so `WasmHmr` observes
/// a complete, rollback-safe `.wasm` artifact.
pub async fn atomic_write_wasm(dest: &Path, bytes: &[u8]) -> Result<(), BuildError> {
    let dest_str = dest.to_string_lossy();
    validate_wasm_plugin_path(&dest_str)?;

    if bytes.len() < WASM_MAGIC_HEADER.len() || bytes[..4] != WASM_MAGIC_HEADER {
        return Err(BuildError::InvalidArtifact {
            plugin_id: dest_str.into_owned(),
            path: dest.to_path_buf(),
            reason: "artifact does not start with valid WebAssembly \\0asm magic header"
                .to_string(),
        });
    }

    atomic_write_bytes(dest, bytes, "WASM artifact").await
}

async fn atomic_write_bytes(dest: &Path, bytes: &[u8], label: &str) -> Result<(), BuildError> {
    let parent = dest.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(dir) = parent {
        tokio::fs::create_dir_all(dir).await.map_err(|err| {
            BuildError::Io(format!(
                "failed to create output directory {}: {err}",
                dir.display()
            ))
        })?;
    }

    let tmp_name = next_cordis_tmp_name();
    let tmp_path = match parent {
        Some(dir) => dir.join(&tmp_name),
        None => PathBuf::from(&tmp_name),
    };

    if let Err(err) = tokio::fs::write(&tmp_path, bytes).await {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(BuildError::Io(format!(
            "failed to write temporary {label} {}: {err}",
            tmp_path.display()
        )));
    }

    if let Err(err) = tokio::fs::rename(&tmp_path, dest).await {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(BuildError::Io(format!(
            "failed to atomically replace {label} {}: {err}",
            dest.display()
        )));
    }

    Ok(())
}

/// Signs `wasm_bytes` with `secret_key` and atomically writes the `postcard`-encoded
/// detached `.wasm.sig` sidecar alongside `wasm_path`.
pub async fn atomic_write_wasm_signature(
    wasm_path: &Path,
    wasm_bytes: &[u8],
    secret_key: &MlDsa65SecretKey,
    plugin_name: Option<String>,
) -> Result<PathBuf, BuildError> {
    let envelope =
        WasmSignatureEnvelope::sign(secret_key, wasm_bytes, plugin_name).map_err(|err| {
            BuildError::Io(format!(
                "failed to sign WASM artifact {}: {err}",
                wasm_path.display()
            ))
        })?;
    let sig_bytes = envelope.to_postcard().map_err(|err| {
        BuildError::Io(format!(
            "failed to encode ML-DSA-65 signature envelope for {}: {err}",
            wasm_path.display()
        ))
    })?;
    let sig_path = WasmSignatureEnvelope::sidecar_path_for(wasm_path);
    atomic_write_bytes(&sig_path, &sig_bytes, "WASM signature sidecar").await?;
    Ok(sig_path)
}

/// Compiles a single resolved plugin using `tokio::process::Command` with explicit `argv`
/// (never a shell) and validates/replaces its `.wasm` output atomically.
pub async fn build_single_plugin(spec: &ResolvedPluginBuild) -> PluginBuildOutcome {
    build_single_plugin_with_signing(spec, None).await
}

/// Compiles a single resolved plugin and, when `signing_key` is provided, atomically writes
/// a detached `postcard`-encoded ML-DSA-65 `.wasm.sig` sidecar alongside the `.wasm` output.
pub async fn build_single_plugin_with_signing(
    spec: &ResolvedPluginBuild,
    signing_key: Option<&MlDsa65SecretKey>,
) -> PluginBuildOutcome {
    // Re-enforce WASM-only policy right before spawning any compiler process.
    validate_wasm_plugin_path(&spec.output_path.to_string_lossy())?;
    if let Some(ref art) = spec.artifact_path {
        validate_wasm_plugin_path(&art.to_string_lossy())?;
    }

    let Some(program) = spec.command_argv.first() else {
        return Err(BuildError::Config(format!(
            "plugin {:?} has an empty build command argv",
            spec.id
        )));
    };
    if program.trim().is_empty() {
        return Err(BuildError::Config(format!(
            "plugin {:?} build command program (argv[0]) cannot be empty",
            spec.id
        )));
    }

    let started = Instant::now();
    let mut cmd = Command::new(program);
    cmd.args(&spec.command_argv[1..])
        .current_dir(&spec.source_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let output = cmd.output().await.map_err(|err| BuildError::Spawn {
        plugin_id: spec.id.clone(),
        program: program.clone(),
        message: err.to_string(),
    })?;

    if !output.status.success() {
        return Err(BuildError::CompileFailed {
            plugin_id: spec.id.clone(),
            exit_code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }

    let bytes_written = finalize_wasm_artifact(spec, signing_key).await?;

    Ok(PluginBuildSuccess {
        plugin_id: spec.id.clone(),
        output_path: spec.output_path.clone(),
        duration: started.elapsed(),
        bytes_written,
    })
}

async fn finalize_wasm_artifact(
    spec: &ResolvedPluginBuild,
    signing_key: Option<&MlDsa65SecretKey>,
) -> Result<usize, BuildError> {
    let produced_path = if let Some(ref art) = spec.artifact_path {
        art.clone()
    } else if spec.uses_default_cargo {
        discover_cargo_wasm_artifact(spec).await?
    } else {
        spec.output_path.clone()
    };

    validate_wasm_plugin_path(&produced_path.to_string_lossy())?;

    let bytes =
        tokio::fs::read(&produced_path)
            .await
            .map_err(|err| BuildError::InvalidArtifact {
                plugin_id: spec.id.clone(),
                path: produced_path.clone(),
                reason: format!("failed to read compiled .wasm artifact: {err}"),
            })?;

    if bytes.len() < WASM_MAGIC_HEADER.len() || bytes[..4] != WASM_MAGIC_HEADER {
        return Err(BuildError::InvalidArtifact {
            plugin_id: spec.id.clone(),
            path: produced_path,
            reason:
                "compiled output is not a valid WebAssembly binary (missing \\0asm magic header)"
                    .to_string(),
        });
    }

    // Write the detached `.wasm.sig` sidecar atomically BEFORE replacing the `.wasm` artifact
    // so hot-reload watchers never observe a `.wasm` binary with a missing or stale signature.
    if let Some(secret_key) = signing_key {
        atomic_write_wasm_signature(&spec.output_path, &bytes, secret_key, Some(spec.id.clone()))
            .await?;
    }

    let same_file =
        canonicalize_best_effort(&produced_path) == canonicalize_best_effort(&spec.output_path);
    if !same_file {
        atomic_write_wasm(&spec.output_path, &bytes).await?;
    }

    Ok(bytes.len())
}

async fn discover_cargo_wasm_artifact(spec: &ResolvedPluginBuild) -> Result<PathBuf, BuildError> {
    let profile = if spec.release { "release" } else { "debug" };
    let target_dir = spec
        .source_dir
        .join("target")
        .join(&spec.target)
        .join(profile);

    if let Some(crate_name) = read_cargo_lib_or_package_name(&spec.source_dir.join("Cargo.toml")) {
        let candidate = target_dir.join(format!("{}.wasm", crate_name.replace('-', "_")));
        if tokio::fs::try_exists(&candidate).await.unwrap_or(false) {
            return Ok(candidate);
        }
    }

    if let Ok(mut entries) = tokio::fs::read_dir(&target_dir).await {
        let mut wasm_files = Vec::new();
        while let Ok(Some(entry)) = entries.next_entry().await {
            let path = entry.path();
            if path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("wasm"))
            {
                wasm_files.push(path);
            }
        }
        wasm_files.sort();
        if wasm_files.len() == 1 {
            return Ok(wasm_files.remove(0));
        }
    }

    if tokio::fs::try_exists(&spec.output_path)
        .await
        .unwrap_or(false)
    {
        return Ok(spec.output_path.clone());
    }

    Err(BuildError::InvalidArtifact {
        plugin_id: spec.id.clone(),
        path: target_dir,
        reason: "could not locate compiled .wasm artifact in Cargo target directory; set `artifact` if your crate outputs to a custom path".to_string(),
    })
}

/// Zero-regex parser for `[lib] name = "..."` or `[package] name = "..."` in `Cargo.toml`.
fn read_cargo_lib_or_package_name(manifest_path: &Path) -> Option<String> {
    let content = std::fs::read_to_string(manifest_path).ok()?;
    let mut section = "";
    let mut package_name: Option<String> = None;
    let mut lib_name: Option<String> = None;

    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim();
            continue;
        }
        if let Some((key, val)) = line.split_once('=')
            && key.trim() == "name"
        {
            let trimmed = val.trim();
            if let Some(unquoted) = trimmed
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| {
                    trimmed
                        .strip_prefix('\'')
                        .and_then(|s| s.strip_suffix('\''))
                })
                && !unquoted.is_empty()
            {
                if section == "lib" {
                    lib_name = Some(unquoted.to_string());
                } else if section == "package" {
                    package_name = Some(unquoted.to_string());
                }
            }
        }
    }

    lib_name.or(package_name)
}

/// Compiles all resolved plugins in bounded parallel batches and returns outcomes in
/// deterministic declaration order.
pub async fn build_all_plugins(specs: &[ResolvedPluginBuild], jobs: Option<usize>) -> BuildSummary {
    build_all_plugins_with_signing(specs, jobs, None).await
}

/// Compiles all resolved plugins in bounded parallel batches, optionally signing each output
/// `.wasm` atomically with `signing_key`.
pub async fn build_all_plugins_with_signing(
    specs: &[ResolvedPluginBuild],
    jobs: Option<usize>,
    signing_key: Option<Arc<MlDsa65SecretKey>>,
) -> BuildSummary {
    if specs.is_empty() {
        return BuildSummary {
            results: Vec::new(),
        };
    }

    let concurrency = jobs.unwrap_or_else(default_build_concurrency).max(1);
    let mut indexed: Vec<(usize, PluginBuildOutcome)> = stream::iter(specs.iter().enumerate())
        .map(|(idx, spec)| {
            let signing_key = signing_key.clone();
            async move {
                (
                    idx,
                    build_single_plugin_with_signing(spec, signing_key.as_deref()).await,
                )
            }
        })
        .buffer_unordered(concurrency)
        .collect()
        .await;

    indexed.sort_by_key(|(idx, _)| *idx);
    BuildSummary {
        results: indexed.into_iter().map(|(_, outcome)| outcome).collect(),
    }
}

/// Normalizes a configured watch extension by trimming whitespace, stripping leading `.`,
/// and lowercasing ASCII characters (e.g. `".WIT"` -> `Some("wit")`).
///
/// Returns `None` for empty entries.
pub fn normalize_watch_extension(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches('.');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_ascii_lowercase())
    }
}

fn expand_watch_ignore_patterns(raw_patterns: &[String]) -> Vec<String> {
    let mut expanded = Vec::with_capacity(raw_patterns.len());
    for raw in raw_patterns {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut normalized = if trimmed.contains('\\') {
            trimmed.replace('\\', "/")
        } else {
            trimmed.to_string()
        };
        let had_trailing_slash = normalized.ends_with('/');
        while let Some(rest) = normalized.strip_prefix("./") {
            normalized = rest.to_string();
        }
        while let Some(rest) = normalized.strip_prefix('/') {
            normalized = rest.to_string();
        }
        while let Some(rest) = normalized.strip_suffix('/') {
            normalized = rest.to_string();
        }
        if normalized.is_empty() {
            continue;
        }

        let has_glob_meta = normalized.contains(['*', '?', '[', '{']);
        if !has_glob_meta {
            if !normalized.contains('/') {
                expanded.push(normalized.clone());
                expanded.push(format!("{normalized}/**"));
                expanded.push(format!("**/{normalized}"));
                expanded.push(format!("**/{normalized}/**"));
            } else {
                expanded.push(normalized.clone());
                expanded.push(format!("{normalized}/**"));
            }
        } else {
            expanded.push(normalized.clone());
            if had_trailing_slash {
                expanded.push(format!("{normalized}/**"));
            } else if let Some(prefix) = normalized.strip_suffix("/**")
                && !prefix.is_empty()
            {
                expanded.push(prefix.to_string());
            }
        }
    }
    expanded
}

/// Compiles `watch_ignore` patterns once into a bounded zero-regex [`GlobMatcher`],
/// mapping [`cordis_fs::GlobError`] to [`BuildError::Config`].
pub fn compile_watch_ignore_matcher(
    watch_ignore: &[String],
) -> Result<Option<GlobMatcher>, BuildError> {
    let expanded = expand_watch_ignore_patterns(watch_ignore);
    if expanded.is_empty() {
        return Ok(None);
    }
    GlobMatcher::try_new(&expanded)
        .map(Some)
        .map_err(|err| BuildError::Config(format!("invalid watch_ignore glob pattern: {err}")))
}

/// Builds a zero-regex [`WatchFilter::Predicate`] for watching a Rust WASM plugin source tree.
///
/// - Always excludes `target/` and `.git/` directories and any descendants beneath them.
/// - Excludes `.wasm` files by default (preventing rebuild loops when outputs live inside `source`).
/// - Matches `.rs`, `Cargo.toml`, `Cargo.lock`, and any explicitly configured relative watch paths.
pub fn source_watch_filter(extra_watch_rel_paths: HashSet<String>) -> WatchFilter {
    let watch_extensions = HashSet::new();
    WatchFilter::Predicate(Arc::new(move |rel: &str, is_dir: bool| {
        matches_source_watch_path_with_filters(
            rel,
            is_dir,
            &extra_watch_rel_paths,
            None,
            &watch_extensions,
        )
    }))
}

/// Builds a zero-regex [`WatchFilter::Predicate`] with compiled `watch_ignore` globs and
/// O(1) `watch_extensions` lookups, failing fast with [`BuildError::Config`] on invalid globs.
pub fn try_source_watch_filter(
    extra_watch_rel_paths: HashSet<String>,
    watch_ignore: &[String],
    watch_extensions: HashSet<String>,
) -> Result<WatchFilter, BuildError> {
    let ignore_matcher = compile_watch_ignore_matcher(watch_ignore)?;
    Ok(WatchFilter::Predicate(Arc::new(
        move |rel: &str, is_dir: bool| {
            matches_source_watch_path_with_filters(
                rel,
                is_dir,
                &extra_watch_rel_paths,
                ignore_matcher.as_ref(),
                &watch_extensions,
            )
        },
    )))
}

/// Pure zero-regex predicate backing [`source_watch_filter`].
pub fn matches_source_watch_path(
    rel: &str,
    is_dir: bool,
    extra_watch_rel_paths: &HashSet<String>,
) -> bool {
    let empty_extensions = HashSet::new();
    matches_source_watch_path_with_filters(
        rel,
        is_dir,
        extra_watch_rel_paths,
        None,
        &empty_extensions,
    )
}

/// Pure zero-regex predicate backing [`try_source_watch_filter`].
///
/// Rejects `target`, `.git`, and compiled `GlobMatcher` ignore matches first, always excludes
/// `.wasm` outputs to prevent rebuild loops, and matches `extra_watch_rel_paths`, `Cargo.toml`,
/// `Cargo.lock`, `.rs`, or any normalized extension in `watch_extensions` in O(1).
pub fn matches_source_watch_path_with_filters(
    rel: &str,
    is_dir: bool,
    extra_watch_rel_paths: &HashSet<String>,
    ignore_matcher: Option<&GlobMatcher>,
    watch_extensions: &HashSet<String>,
) -> bool {
    let trimmed = rel.trim_matches(['/', '\\']);
    if trimmed.is_empty() {
        return is_dir;
    }

    for component in trimmed.split(['/', '\\']) {
        if component == "target" || component == ".git" {
            return false;
        }
    }

    if let Some(matcher) = ignore_matcher {
        if trimmed.contains('\\') {
            let posix = trimmed.replace('\\', "/");
            if matcher.is_match(&posix) {
                return false;
            }
        } else if matcher.is_match(trimmed) {
            return false;
        }
    }

    if is_dir {
        return true;
    }

    let file_name = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    if let Some((_, ext)) = file_name.rsplit_once('.')
        && ext.eq_ignore_ascii_case("wasm")
    {
        return false;
    }

    if !extra_watch_rel_paths.is_empty() && matches_extra_watch(trimmed, extra_watch_rel_paths) {
        return true;
    }

    if file_name == "Cargo.toml" || file_name == "Cargo.lock" {
        return true;
    }
    if let Some((_, ext)) = file_name.rsplit_once('.') {
        if ext.eq_ignore_ascii_case("rs") {
            return true;
        }
        if !watch_extensions.is_empty() {
            if watch_extensions.contains(ext) {
                return true;
            }
            if ext.bytes().any(|b| b.is_ascii_uppercase())
                && watch_extensions.contains(&ext.to_ascii_lowercase())
            {
                return true;
            }
        }
    }
    false
}

fn matches_extra_watch(rel: &str, extra_watch_rel_paths: &HashSet<String>) -> bool {
    if extra_watch_rel_paths.contains(rel) {
        return true;
    }
    let mut end = rel.len();
    while let Some(pos) = rel[..end].rfind('/') {
        if extra_watch_rel_paths.contains(&rel[..pos]) {
            return true;
        }
        end = pos;
    }
    false
}

/// O(1) `HashMap`-backed index mapping watched source roots and exact watch files to plugin indices.
///
/// Resolving a changed filesystem path walks only `Path::ancestors()` (O(path depth) `HashMap`
/// probes), completely avoiding linear scans across plugins or directories.
#[derive(Debug, Default, Clone)]
pub struct SourceWatchIndex {
    root_to_plugins: HashMap<PathBuf, Vec<usize>>,
    exact_file_to_plugins: HashMap<PathBuf, Vec<usize>>,
    root_extra_watch: HashMap<PathBuf, HashSet<String>>,
    root_watch_ignore: HashMap<PathBuf, Vec<String>>,
    root_watch_extensions: HashMap<PathBuf, HashSet<String>>,
}

impl SourceWatchIndex {
    /// Builds an O(1) watch index from resolved plugin build specs.
    pub fn from_specs(specs: &[ResolvedPluginBuild]) -> Self {
        let mut index = Self::default();
        for (idx, spec) in specs.iter().enumerate() {
            index.register_dir(
                spec.source_dir.clone(),
                idx,
                &spec.extra_watch_rel_paths,
                &spec.watch_ignore,
                &spec.watch_extensions,
            );
            for target in &spec.watch_targets {
                if target.is_file() {
                    index.register_exact_file(target.clone(), idx);
                } else {
                    index.register_dir(
                        target.clone(),
                        idx,
                        &HashSet::new(),
                        &spec.watch_ignore,
                        &spec.watch_extensions,
                    );
                }
            }
        }
        index
    }

    fn register_dir(
        &mut self,
        dir: PathBuf,
        plugin_idx: usize,
        extra_rel: &HashSet<String>,
        watch_ignore: &[String],
        watch_extensions: &HashSet<String>,
    ) {
        let entry = self.root_to_plugins.entry(dir.clone()).or_default();
        if !entry.contains(&plugin_idx) {
            entry.push(plugin_idx);
        }
        let extra = self.root_extra_watch.entry(dir.clone()).or_default();
        extra.extend(extra_rel.iter().cloned());

        let ignores = self.root_watch_ignore.entry(dir.clone()).or_default();
        for pattern in watch_ignore {
            if !ignores.iter().any(|existing| existing == pattern) {
                ignores.push(pattern.clone());
            }
        }

        let exts = self.root_watch_extensions.entry(dir).or_default();
        exts.extend(watch_extensions.iter().cloned());
    }

    fn register_exact_file(&mut self, file: PathBuf, plugin_idx: usize) {
        let entry = self.exact_file_to_plugins.entry(file).or_default();
        if !entry.contains(&plugin_idx) {
            entry.push(plugin_idx);
        }
    }

    /// Returns all unique watched root directories paired with their merged extra relative watch paths.
    pub fn watched_dirs(&self) -> impl Iterator<Item = (&PathBuf, &HashSet<String>)> {
        self.root_extra_watch.iter()
    }

    /// Returns the merged `watch_ignore` patterns configured for `dir`.
    pub fn watch_ignore_for(&self, dir: &Path) -> &[String] {
        self.root_watch_ignore
            .get(dir)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Returns the merged normalized `watch_extensions` configured for `dir`.
    pub fn watch_extensions_for(&self, dir: &Path) -> Option<&HashSet<String>> {
        self.root_watch_extensions.get(dir)
    }

    /// Returns all unique exact watched file paths.
    pub fn watched_files(&self) -> impl Iterator<Item = &PathBuf> {
        self.exact_file_to_plugins.keys()
    }

    /// Resolves all plugin indices affected by `changed_path` in O(path depth) `HashMap` lookups.
    pub fn resolve_plugins(&self, changed_path: &Path) -> Vec<usize> {
        let mut matched = Vec::new();
        let mut seen = HashSet::new();

        if let Some(indices) = self.exact_file_to_plugins.get(changed_path) {
            for &idx in indices {
                if seen.insert(idx) {
                    matched.push(idx);
                }
            }
        }

        for ancestor in changed_path.ancestors() {
            if let Some(indices) = self.root_to_plugins.get(ancestor) {
                for &idx in indices {
                    if seen.insert(idx) {
                        matched.push(idx);
                    }
                }
            }
        }

        matched.sort_unstable();
        matched
    }
}

/// Lifecycle event emitted by [`DevWatchCoordinator::next_event`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DevBuildEvent {
    /// A rebuild was scheduled and started for `plugin_id`.
    Started { plugin_id: String },
    /// A previous in-flight build for `plugin_id` was cancelled due to a newer edit.
    Cancelled { plugin_id: String },
    /// Plugin rebuild succeeded and atomically updated its `.wasm` artifact.
    Succeeded(PluginBuildSuccess),
    /// Plugin rebuild failed; previous `.wasm` artifact and live Wasmtime fiber remain active.
    Failed {
        plugin_id: String,
        error: BuildError,
    },
}

struct ActiveSourceWatch {
    watcher: Arc<Watcher>,
    unsub: Option<Box<dyn FnOnce() + Send>>,
}

impl ActiveSourceWatch {
    fn dispose(&mut self) {
        if let Some(unsub) = self.unsub.take() {
            unsub();
        }
        self.watcher.dispose();
    }
}

struct InFlightBuild {
    generation: u64,
    handle: JoinHandle<()>,
}

/// Coordinates zero-regex source watching, per-plugin debouncing, stale-build cancellation,
/// and atomic `.wasm` rebuilds during `cordis dev`.
pub struct DevWatchCoordinator {
    specs: Vec<ResolvedPluginBuild>,
    index: SourceWatchIndex,
    debounce: Duration,
    signing_key: Option<Arc<MlDsa65SecretKey>>,
    watches: Vec<ActiveSourceWatch>,
    change_rx: mpsc::UnboundedReceiver<PathBuf>,
    change_tx: mpsc::UnboundedSender<PathBuf>,
    build_done_tx: mpsc::UnboundedSender<(usize, u64, PluginBuildOutcome)>,
    build_done_rx: mpsc::UnboundedReceiver<(usize, u64, PluginBuildOutcome)>,
    pending_deadlines: HashMap<usize, tokio::time::Instant>,
    in_flight: HashMap<usize, InFlightBuild>,
    latest_generation: HashMap<usize, u64>,
    next_generation: u64,
    queued_events: std::collections::VecDeque<DevBuildEvent>,
}

impl DevWatchCoordinator {
    /// Attaches `cordis_fs::Fs::watch` watchers for all resolved plugin source directories
    /// and watch targets using zero-regex `WatchFilter::Predicate`.
    pub fn start(
        fs: &Fs,
        specs: Vec<ResolvedPluginBuild>,
        debounce: Duration,
    ) -> Result<Self, BuildError> {
        Self::start_with_signing(fs, specs, debounce, None)
    }

    /// Attaches source watchers and signs every rebuilt `.wasm` artifact atomically when
    /// `signing_key` is provided.
    pub fn start_with_signing(
        fs: &Fs,
        specs: Vec<ResolvedPluginBuild>,
        debounce: Duration,
        signing_key: Option<Arc<MlDsa65SecretKey>>,
    ) -> Result<Self, BuildError> {
        let index = SourceWatchIndex::from_specs(&specs);
        let (change_tx, change_rx) = mpsc::unbounded_channel();
        let (build_done_tx, build_done_rx) = mpsc::unbounded_channel();
        let mut watches: Vec<ActiveSourceWatch> = Vec::new();

        // Compile all per-root watch filters up front so invalid ignore globs fail fast
        // with `BuildError::Config` before any filesystem watchers are started.
        let mut compiled_dir_watches = Vec::with_capacity(index.root_extra_watch.len());
        for (dir, extra_rel) in index.watched_dirs() {
            let url = Url::from_directory_path(dir).map_err(|()| {
                BuildError::Io(format!(
                    "failed to convert watched source directory {} to file:// URL",
                    dir.display()
                ))
            })?;
            let watch_ignore = index.watch_ignore_for(dir);
            let watch_extensions = index.watch_extensions_for(dir).cloned().unwrap_or_default();
            let filter =
                try_source_watch_filter(extra_rel.clone(), watch_ignore, watch_extensions)?;
            compiled_dir_watches.push((dir.clone(), url, filter));
        }

        for (dir, url, filter) in compiled_dir_watches {
            let options = WatchOptions {
                filter: Some(filter),
                debounce_ms: None,
            };
            let watcher = fs.watch(PathInput::from(url), options).map_err(|err| {
                for w in &mut watches {
                    w.dispose();
                }
                BuildError::Io(format!(
                    "failed to watch plugin source directory {}: {err}",
                    dir.display()
                ))
            })?;
            let tx = change_tx.clone();
            let unsub = watcher.on_change(move |changed_url| {
                if changed_url.scheme() == "file"
                    && let Ok(path) = changed_url.to_file_path()
                {
                    let _ = tx.send(path);
                }
            });
            watches.push(ActiveSourceWatch {
                watcher,
                unsub: Some(unsub),
            });
        }

        for file in index.watched_files() {
            let url = Url::from_file_path(file).map_err(|()| {
                BuildError::Io(format!(
                    "failed to convert watched file {} to file:// URL",
                    file.display()
                ))
            })?;
            let watcher = fs
                .watch(PathInput::from(url), WatchOptions::default())
                .map_err(|err| {
                    for w in &mut watches {
                        w.dispose();
                    }
                    BuildError::Io(format!(
                        "failed to watch plugin file {}: {err}",
                        file.display()
                    ))
                })?;
            let tx = change_tx.clone();
            let unsub = watcher.on_change(move |changed_url| {
                if changed_url.scheme() == "file"
                    && let Ok(path) = changed_url.to_file_path()
                {
                    let _ = tx.send(path);
                }
            });
            watches.push(ActiveSourceWatch {
                watcher,
                unsub: Some(unsub),
            });
        }

        Ok(Self {
            specs,
            index,
            debounce,
            signing_key,
            watches,
            change_rx,
            change_tx,
            build_done_tx,
            build_done_rx,
            pending_deadlines: HashMap::new(),
            in_flight: HashMap::new(),
            latest_generation: HashMap::new(),
            next_generation: 0,
            queued_events: std::collections::VecDeque::new(),
        })
    }

    /// Returns the number of active source watchers.
    pub fn watched_count(&self) -> usize {
        self.watches.len()
    }

    /// Manually notifies the coordinator of a changed file path (useful for deterministic tests).
    pub fn notify_path(&self, path: PathBuf) {
        let _ = self.change_tx.send(path);
    }

    /// Drives one source-watch or rebuild lifecycle step.
    ///
    /// Resolves with a [`DevBuildEvent`] whenever a build starts, cancels, succeeds, or fails.
    pub async fn next_event(&mut self, logger: &Logger) -> DevBuildEvent {
        loop {
            if let Some(ev) = self.queued_events.pop_front() {
                return ev;
            }

            let next_deadline = self.pending_deadlines.values().copied().min();

            tokio::select! {
                maybe_path = self.change_rx.recv() => {
                    if let Some(raw_path) = maybe_path {
                        self.handle_changed_path(raw_path, logger);
                    } else {
                        std::future::pending::<()>().await;
                    }
                }
                () = async {
                    if let Some(deadline) = next_deadline {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                }, if next_deadline.is_some() => {
                    self.flush_due_builds(logger);
                }
                maybe_done = self.build_done_rx.recv() => {
                    if let Some((plugin_idx, generation, outcome)) = maybe_done {
                        self.handle_build_completion(plugin_idx, generation, outcome, logger);
                    }
                }
            }
        }
    }

    fn handle_changed_path(&mut self, raw_path: PathBuf, logger: &Logger) {
        let mut plugin_indices = self.index.resolve_plugins(&raw_path);
        if plugin_indices.is_empty() {
            let canonical = canonicalize_best_effort(&raw_path);
            if canonical != raw_path {
                plugin_indices = self.index.resolve_plugins(&canonical);
            }
        }
        if plugin_indices.is_empty() {
            return;
        }

        let deadline = tokio::time::Instant::now() + self.debounce;
        for plugin_idx in plugin_indices {
            self.pending_deadlines.insert(plugin_idx, deadline);

            // Cancel any stale in-flight build for this plugin immediately when a newer edit arrives.
            if let Some(stale) = self.in_flight.remove(&plugin_idx) {
                stale.handle.abort();
                self.next_generation += 1;
                self.latest_generation
                    .insert(plugin_idx, self.next_generation);
                let plugin_id = self.specs[plugin_idx].id.clone();
                logger.info(vec![format!(
                    "cancelled stale in-flight build for plugin {plugin_id} (newer edit detected)"
                )
                .into()]);
                self.queued_events
                    .push_back(DevBuildEvent::Cancelled { plugin_id });
            }
        }
    }

    fn flush_due_builds(&mut self, logger: &Logger) {
        let now = tokio::time::Instant::now();
        let mut due: Vec<usize> = self
            .pending_deadlines
            .iter()
            .filter_map(|(&idx, &deadline)| (deadline <= now).then_some(idx))
            .collect();
        due.sort_unstable();

        for plugin_idx in due {
            self.pending_deadlines.remove(&plugin_idx);
            self.spawn_plugin_build(plugin_idx, logger);
        }
    }

    fn spawn_plugin_build(&mut self, plugin_idx: usize, logger: &Logger) {
        if let Some(stale) = self.in_flight.remove(&plugin_idx) {
            stale.handle.abort();
        }

        self.next_generation += 1;
        let generation = self.next_generation;
        self.latest_generation.insert(plugin_idx, generation);

        let spec = self.specs[plugin_idx].clone();
        let plugin_id = spec.id.clone();
        logger.info(vec![
            format!("rebuilding wasm plugin {plugin_id}...").into(),
        ]);

        let done_tx = self.build_done_tx.clone();
        let signing_key = self.signing_key.clone();
        let handle = tokio::spawn(async move {
            let outcome = build_single_plugin_with_signing(&spec, signing_key.as_deref()).await;
            let _ = done_tx.send((plugin_idx, generation, outcome));
        });

        self.in_flight
            .insert(plugin_idx, InFlightBuild { generation, handle });
        self.queued_events
            .push_back(DevBuildEvent::Started { plugin_id });
    }

    fn handle_build_completion(
        &mut self,
        plugin_idx: usize,
        generation: u64,
        outcome: PluginBuildOutcome,
        logger: &Logger,
    ) {
        if self.latest_generation.get(&plugin_idx).copied() != Some(generation) {
            return;
        }
        if self
            .in_flight
            .get(&plugin_idx)
            .is_some_and(|active| active.generation == generation)
        {
            self.in_flight.remove(&plugin_idx);
        }

        match outcome {
            Ok(success) => {
                logger.info(vec![
                    format!(
                        "built wasm plugin {} -> {} ({} bytes in {}ms)",
                        success.plugin_id,
                        success.output_path.display(),
                        success.bytes_written,
                        success.duration.as_millis()
                    )
                    .into(),
                ]);
                self.queued_events
                    .push_back(DevBuildEvent::Succeeded(success));
            }
            Err(err) => {
                let plugin_id = self.specs[plugin_idx].id.clone();
                logger.error(vec![
                    format!("wasm plugin build error (keeping previous .wasm active): {err}")
                        .into(),
                ]);
                self.queued_events.push_back(DevBuildEvent::Failed {
                    plugin_id,
                    error: err,
                });
            }
        }
    }

    /// Disposes all active source watchers and aborts any in-flight compiler tasks.
    pub async fn shutdown(mut self) {
        for watch in &mut self.watches {
            watch.dispose();
        }
        self.watches.clear();
        for (_, active) in self.in_flight.drain() {
            active.handle.abort();
        }
    }
}

impl Drop for DevWatchCoordinator {
    fn drop(&mut self) {
        for watch in &mut self.watches {
            watch.dispose();
        }
        for (_, active) in self.in_flight.drain() {
            active.handle.abort();
        }
    }
}

/// Resolves the active ML-DSA-65 signing session for `cordis dev`.
///
/// - When `--sign-key <path>` is passed, loads that persistent secret key.
/// - When neither `--allow-unsigned-wasm`, `--sign-key`, nor `--trust-key` is provided,
///   generates an ephemeral in-memory [`MlDsa65Keypair`], logs a concise notice, and returns
///   its secret key for build signing plus its public key for injection into the session
///   [`cordis_wasm_host::WasmTrustStore`].
pub fn resolve_dev_signing_session(
    options: &DevOptions,
    logger: &Logger,
) -> Result<(Option<Arc<MlDsa65SecretKey>>, Vec<MlDsa65PublicKey>), BuildError> {
    if let Some(ref key_path) = options.sign_key {
        let sk = load_secret_key(Path::new(key_path)).map_err(BuildError::Config)?;
        return Ok((Some(Arc::new(sk)), Vec::new()));
    }
    if !options.config.allow_unsigned_wasm && options.config.trust_keys.is_empty() {
        let keypair = MlDsa65Keypair::generate().map_err(|err| {
            BuildError::Io(format!(
                "failed to generate ephemeral ML-DSA-65 dev keypair: {err}"
            ))
        })?;
        logger.info(vec![
            format!(
                "ephemeral ML-DSA-65 dev signing enabled for this session (key_id: {}, in-memory only; production runs require `cordis keygen`, `cordis build --sign-key`, and `cordis run --trust-key`)",
                keypair.public_key().key_id()
            )
            .into(),
        ]);
        let pk = keypair.public_key().clone();
        let sk = keypair.secret_key().clone();
        return Ok((Some(Arc::new(sk)), vec![pk]));
    }
    Ok((None, Vec::new()))
}

/// Executes `cordis build [path]`, compiling all declared source plugins in parallel,
/// optionally signing them with `--sign-key`, printing status/diagnostics, and returning
/// an exit code (`0` on success, `1` on failure).
pub async fn run_build(
    options: &BuildOptions,
    env_map: &BTreeMap<String, String>,
) -> Result<i32, BuildError> {
    let signing_key = match options.sign_key.as_deref() {
        Some(key_path) => {
            let sk = load_secret_key(Path::new(key_path)).map_err(BuildError::Config)?;
            Some(Arc::new(sk))
        }
        None => None,
    };
    let run_opts = BuildRunOptions {
        release: options.release,
        target: options.target.clone(),
        jobs: options.jobs,
        ..BuildRunOptions::default()
    };
    let specs = load_plugin_builds_from_file(Path::new(&options.path), env_map, &[], &run_opts)?;
    if specs.is_empty() {
        println!(
            "No source-backed WASM plugins declared in {}.",
            options.path
        );
        return Ok(0);
    }

    let summary = build_all_plugins_with_signing(&specs, options.jobs, signing_key).await;
    for outcome in &summary.results {
        match outcome {
            Ok(success) => {
                println!(
                    "Built {} -> {} ({} bytes in {}ms)",
                    success.plugin_id,
                    success.output_path.display(),
                    success.bytes_written,
                    success.duration.as_millis()
                );
            }
            Err(err) => {
                eprintln!("cordis build error: {err}");
            }
        }
    }

    if summary.is_ok() {
        println!(
            "Build succeeded: {} WASM plugin(s) compiled.",
            summary.succeeded_count()
        );
        Ok(0)
    } else {
        eprintln!(
            "Build failed: {} succeeded, {} failed.",
            summary.succeeded_count(),
            summary.failed_count()
        );
        Ok(1)
    }
}

/// Executes `cordis dev [path]`:
/// 1. Loads and validates declared plugin builds and initializes ephemeral/explicit ML-DSA-65 signing.
/// 2. Compiles (and signs) all declared source plugins initially.
/// 3. Boots `NativeRuntime` in watch mode (`watch = true`) with explicit env map & session trust store.
/// 4. Watches plugin source directories and automatically rebuilds, signs, & hot-reloads on edit.
pub async fn run_dev(
    options: DevOptions,
    env_map: &BTreeMap<String, String>,
) -> Result<i32, BuildError> {
    let logger_service =
        build_logger(&options.config, true).map_err(|err| BuildError::Io(err.to_string()))?;
    let logger = logger_service.logger("dev");

    let (signing_key, extra_trust_keys) = resolve_dev_signing_session(&options, &logger)?;

    let run_opts = BuildRunOptions {
        release: options.release,
        target: options.target.clone(),
        jobs: options.jobs,
        watch_ignore: options.watch_ignore.clone(),
        watch_extensions: options.watch_extensions.clone(),
    };
    let specs = load_plugin_builds_from_file(
        Path::new(&options.config.path),
        env_map,
        &options.config.plugin_builds,
        &run_opts,
    )?;

    if !specs.is_empty() {
        logger.info(vec![
            format!(
                "building {} WASM plugin(s) before starting dev runtime...",
                specs.len()
            )
            .into(),
        ]);
        let summary =
            build_all_plugins_with_signing(&specs, options.jobs, signing_key.clone()).await;
        for outcome in &summary.results {
            match outcome {
                Ok(success) => {
                    logger.info(vec![
                        format!(
                            "built {} -> {} ({} bytes in {}ms)",
                            success.plugin_id,
                            success.output_path.display(),
                            success.bytes_written,
                            success.duration.as_millis()
                        )
                        .into(),
                    ]);
                }
                Err(err) => {
                    eprintln!("cordis dev initial build error: {err}");
                }
            }
        }
        if !summary.is_ok() {
            return Ok(1);
        }
    }

    let mut worker_config = options.config;
    if worker_config.mode.is_none() {
        worker_config.mode = Some(crate::env_loader::resolve_effective_mode(
            &options.env,
            env_map,
        ));
    }
    worker_config.watch = true;
    worker_config.daemon.enabled = false;

    let mut runtime =
        NativeRuntime::boot_with_options(&worker_config, &logger, Some(env_map), &extra_trust_keys)
            .await
            .map_err(|err| BuildError::Io(err.to_string()))?;

    let mut coordinator = DevWatchCoordinator::start_with_signing(
        runtime.fs(),
        specs,
        Duration::from_millis(options.debounce_ms),
        signing_key,
    )?;

    logger.info(vec![
        format!(
            "cordis dev ready (config: {}, watching {} source target(s), {} wasm plugin(s))",
            runtime.include().url(),
            coordinator.watched_count(),
            runtime.watched_wasm_count()
        )
        .into(),
    ]);

    let shutdown_signal = loop {
        tokio::select! {
            sig = wait_for_termination_signal() => {
                logger.info(vec![format!("shutting down cordis dev ({sig})").into()]);
                break Some(sig);
            }
            () = runtime.next_watch_event(&logger) => {}
            _event = coordinator.next_event(&logger) => {}
        }
    };

    coordinator.shutdown().await;
    runtime.shutdown(shutdown_signal).await;
    logger_service.flush();
    Ok(0)
}

fn default_build_concurrency() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .max(1)
}

fn resolve_relative_path(base_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base_dir.join(path)
    }
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn to_posix_relative(rel: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for comp in rel.components() {
        let s = comp.as_os_str().to_str()?;
        if !s.is_empty() && s != "." {
            parts.push(s);
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

/// Generates a temporary filename matching `cordis_fs::is_temporary_file` (`.cordis-<12 hex>.tmp`)
/// so `cordis-fs` watchers ignore in-progress atomic staging writes.
fn next_cordis_tmp_name() -> String {
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = u64::from(std::process::id());
    let mixed = (pid << 20) ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let hex12 = mixed & 0xffff_ffff_ffff;
    format!(".cordis-{hex12:012x}.tmp")
}
