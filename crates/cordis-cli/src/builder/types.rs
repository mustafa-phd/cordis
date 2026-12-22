use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use cordis_include::{interpolate_env, parse_yaml};

use super::toolchain::{preset_build_steps, resolve_plugin_toolchain};
use super::watch::normalize_watch_extension;
use crate::config::{
    DEFAULT_WASM_BUILD_TARGET, DEFAULT_WIT_WORLD, PluginBuildConfig, PluginBuildConfigError,
    PluginPolicyError, PluginToolchain, extract_plugin_builds, validate_wasm_plugin_path,
    validate_wit_world,
};

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Execution options shared by `cordis build` and `cordis dev`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildRunOptions {
    /// Build with release optimizations enabled when using toolchain presets.
    pub release: bool,
    /// Target triple for presets that accept a target (Rust, C/C++, Go/TinyGo; defaults to `wasm32-wasip2`).
    pub target: String,
    /// Optional WIT world override (`plugin` or `plugin-with-schema`) applied to polyglot presets.
    pub world: Option<String>,
    /// Maximum number of independent plugins to compile concurrently.
    pub jobs: Option<usize>,
    /// Optional ML-DSA-65 secret key path to sign built `.wasm` artifacts (`.wasm.sig`).
    pub sign_key: Option<String>,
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
            world: None,
            jobs: None,
            sign_key: None,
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
    /// Resolved polyglot toolchain preset (auto-detected or explicitly configured).
    pub toolchain: PluginToolchain,
    /// Optional resolved ML-DSA-65 secret key path for signing this plugin's `.wasm` output.
    pub sign_key_path: Option<PathBuf>,
    /// Additional configured watch targets (files or directories, resolved to absolute paths).
    pub watch_targets: Vec<PathBuf>,
    /// Extra relative POSIX paths under `source_dir` explicitly allowed by the zero-regex watch filter.
    pub extra_watch_rel_paths: HashSet<String>,
    /// Merged ignore glob patterns (config + CLI) excluded from source watching.
    pub watch_ignore: Vec<String>,
    /// Extra directory component names excluded from source watching in O(1) via `HashSet`.
    pub ignore_dirs: HashSet<String>,
    /// Normalized lowercase extra file extensions (without leading `.`) that trigger rebuilds in O(1).
    pub watch_extensions: HashSet<String>,
    /// Destination `.wasm` artifact path (strictly validated).
    pub output_path: PathBuf,
    /// Optional intermediate `.wasm` artifact path produced by the build command.
    pub artifact_path: Option<PathBuf>,
    /// Ordered sequence of prerequisite argument vectors executed directly via
    /// `tokio::process::Command` (never a shell) before `command_argv`.
    pub pre_command_steps: Vec<Vec<String>>,
    /// Primary (final) explicit argument vector passed directly to `tokio::process::Command`
    /// (never a shell).
    pub command_argv: Vec<String>,
    /// Whether `command_argv` was synthesized as the default `cargo build` command.
    pub uses_default_cargo: bool,
    /// Whether this build uses a synthesized preset (as opposed to an explicit `build: [...]` argv).
    pub uses_preset_build: bool,
    /// Whether post-build artifact discovery should fall back to scanning `source_dir/build/`.
    pub uses_build_dir_discovery: bool,
    /// Active target triple for toolchain presets that accept a target triple.
    pub target: String,
    /// Resolved WIT world (`plugin` or `plugin-with-schema`) targeted by polyglot presets.
    pub world: String,
    /// Whether release profile is active for toolchain presets.
    pub release: bool,
}

impl ResolvedPluginBuild {
    /// Returns the ordered sequence of direct `argv` steps executed for this plugin build.
    pub fn command_steps(&self) -> Vec<&[String]> {
        let mut steps: Vec<&[String]> = self.pre_command_steps.iter().map(Vec::as_slice).collect();
        if !self.command_argv.is_empty() {
            steps.push(self.command_argv.as_slice());
        }
        steps
    }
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

        let mut ignore_dirs = HashSet::with_capacity(cfg.ignore_dirs.len());
        for dir in &cfg.ignore_dirs {
            let trimmed = dir.trim().trim_matches(['/', '\\']);
            if !trimmed.is_empty() {
                ignore_dirs.insert(trimmed.to_string());
            }
        }

        let mut watch_extensions =
            HashSet::with_capacity(cfg.watch_extensions.len() + options.watch_extensions.len());
        for ext in cfg.watch_extensions.iter().chain(&options.watch_extensions) {
            if let Some(normalized) = normalize_watch_extension(ext) {
                watch_extensions.insert(normalized);
            }
        }

        let toolchain = resolve_plugin_toolchain(cfg.toolchain, &source_dir);
        let raw_world = options
            .world
            .as_deref()
            .or(cfg.world.as_deref())
            .unwrap_or(DEFAULT_WIT_WORLD);
        let world = validate_wit_world(raw_world)
            .map_err(BuildError::Config)?
            .to_string();
        let sign_key_path = options
            .sign_key
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                cfg.sign_key
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(|raw| resolve_relative_path(base_dir, Path::new(raw.trim())))
            });

        let uses_preset_build = cfg.build.is_empty();
        let (pre_command_steps, command_argv, uses_default_cargo, preset_artifact) =
            if uses_preset_build {
                let (mut steps, preset_art) = preset_build_steps(
                    toolchain,
                    &source_dir,
                    &output_path,
                    &options.target,
                    options.release,
                    &world,
                )?;
                let final_argv = steps.pop().unwrap_or_default();
                let is_cargo = matches!(toolchain, PluginToolchain::Rust | PluginToolchain::Auto);
                (steps, final_argv, is_cargo, preset_art)
            } else {
                (Vec::new(), cfg.build.clone(), false, None)
            };

        let uses_build_dir_discovery = uses_preset_build
            && artifact_path.is_none()
            && matches!(toolchain, PluginToolchain::C | PluginToolchain::Cpp)
            && (source_dir.join("Makefile").is_file()
                || source_dir.join("CMakeLists.txt").is_file());

        let artifact_path = artifact_path.or(preset_artifact);

        resolved.push(ResolvedPluginBuild {
            id,
            source_dir,
            toolchain,
            sign_key_path,
            watch_targets,
            extra_watch_rel_paths,
            watch_ignore,
            ignore_dirs,
            watch_extensions,
            output_path,
            artifact_path,
            pre_command_steps,
            command_argv,
            uses_default_cargo,
            uses_preset_build,
            uses_build_dir_discovery,
            target: options.target.clone(),
            world,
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

pub(super) fn default_build_concurrency() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .max(1)
}

pub(super) fn resolve_relative_path(base_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base_dir.join(path)
    }
}

pub(super) fn canonicalize_best_effort(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

pub(super) fn to_posix_relative(rel: &Path) -> Option<String> {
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
pub(super) fn next_cordis_tmp_name() -> String {
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = u64::from(std::process::id());
    let mixed = (pid << 20) ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let hex12 = mixed & 0xffff_ffff_ffff;
    format!(".cordis-{hex12:012x}.tmp")
}
