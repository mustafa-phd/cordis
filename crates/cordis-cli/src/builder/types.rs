use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use cordis_config_core::{interpolate_env, parse_yaml};

use super::watch::normalize_watch_extension;
use crate::config::{
    DEFAULT_WASM_BUILD_TARGET, PluginBuildConfig, PluginBuildConfigError, PluginPolicyError,
    PluginToolchain, extract_plugin_builds, validate_wasm_plugin_path,
};

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Execution options shared by `cordis build` and `cordis dev`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildRunOptions {
    /// Build with release optimizations enabled when using toolchain presets.
    pub release: bool,
    /// Target triple for presets that accept a target (Rust, C/C++, Go/TinyGo; defaults to `wasm32-wasip2`).
    pub target: String,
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
    /// Explicit argument vector passed directly to `tokio::process::Command` (never a shell).
    pub command_argv: Vec<String>,
    /// Whether `command_argv` was synthesized as the default `cargo build` command.
    pub uses_default_cargo: bool,
    /// Active target triple for toolchain presets that accept a target triple.
    pub target: String,
    /// Whether release profile is active for toolchain presets.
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

        let (command_argv, uses_default_cargo) = if cfg.build.is_empty() {
            let argv = preset_build_command(
                toolchain,
                &source_dir,
                &output_path,
                &options.target,
                options.release,
            );
            (
                argv,
                matches!(toolchain, PluginToolchain::Rust | PluginToolchain::Auto),
            )
        } else {
            (cfg.build.clone(), false)
        };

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

/// Deterministically probes `source_dir` for marker files in fixed priority order (zero regex).
pub fn detect_plugin_toolchain(source_dir: &Path) -> Option<PluginToolchain> {
    if source_dir.join("Cargo.toml").is_file() {
        return Some(PluginToolchain::Rust);
    }
    if source_dir.join("go.mod").is_file() {
        return Some(PluginToolchain::Go);
    }
    if source_dir.join("pyproject.toml").is_file() || source_dir.join("requirements.txt").is_file()
    {
        return Some(PluginToolchain::Python);
    }
    if source_dir.join("tsconfig.json").is_file() {
        return Some(PluginToolchain::Ts);
    }
    if source_dir.join("package.json").is_file() {
        return Some(PluginToolchain::Js);
    }
    if find_first_with_exts(source_dir, &["cpp", "cc", "cxx"]).is_some() {
        return Some(PluginToolchain::Cpp);
    }
    if find_first_with_exts(source_dir, &["c"]).is_some()
        || source_dir.join("CMakeLists.txt").is_file()
        || source_dir.join("Makefile").is_file()
    {
        return Some(PluginToolchain::C);
    }
    None
}

/// Resolves the active [`PluginToolchain`], falling back to [`PluginToolchain::Rust`] when
/// `Auto`/omitted and no marker file is found.
pub fn resolve_plugin_toolchain(
    configured: Option<PluginToolchain>,
    source_dir: &Path,
) -> PluginToolchain {
    match configured {
        Some(PluginToolchain::Auto) | None => {
            detect_plugin_toolchain(source_dir).unwrap_or(PluginToolchain::Rust)
        }
        Some(explicit) => explicit,
    }
}

/// Synthesizes a direct `tokio::process::Command` argv vector (never a shell) for `toolchain`.
pub fn preset_build_command(
    toolchain: PluginToolchain,
    source_dir: &Path,
    output_path: &Path,
    target: &str,
    release: bool,
) -> Vec<String> {
    let out = output_path.to_string_lossy().into_owned();
    match toolchain {
        PluginToolchain::Auto | PluginToolchain::Rust => {
            let mut argv = vec![
                "cargo".into(),
                "build".into(),
                "--target".into(),
                target.into(),
            ];
            if release {
                argv.push("--release".into());
            }
            argv
        }
        PluginToolchain::Go => {
            let go_target = match target.trim() {
                "wasm32-wasip2" => "wasip2",
                "wasm32-wasip1" | "wasm32-wasi" => "wasi",
                other => other,
            };
            let mut argv = vec![
                "tinygo".into(),
                "build".into(),
                "-target".into(),
                go_target.into(),
            ];
            if release {
                argv.push("-no-debug".into());
            }
            argv.extend(["-o".into(), out, ".".into()]);
            argv
        }
        PluginToolchain::Python => {
            let wit = probe_first(
                source_dir,
                &["wit", "cordis-plugin.wit", "wit/cordis-plugin.wit"],
                false,
            )
            .unwrap_or("wit");
            let module = [
                ("app.py", "app"),
                ("plugin.py", "plugin"),
                ("main.py", "main"),
            ]
            .into_iter()
            .find_map(|(f, m)| source_dir.join(f).is_file().then_some(m))
            .unwrap_or("app");
            vec![
                "componentize-py".into(),
                "-d".into(),
                wit.into(),
                "-w".into(),
                "plugin".into(),
                "componentize".into(),
                module.into(),
                "-o".into(),
                out,
            ]
        }
        PluginToolchain::Js | PluginToolchain::Ts => {
            let entry = if toolchain == PluginToolchain::Ts {
                probe_first(
                    source_dir,
                    &[
                        "dist/index.js",
                        "src/index.ts",
                        "index.ts",
                        "src/plugin.ts",
                        "plugin.ts",
                    ],
                    true,
                )
                .unwrap_or("src/index.ts")
            } else {
                probe_first(
                    source_dir,
                    &["src/index.js", "index.js", "src/plugin.js", "plugin.js"],
                    true,
                )
                .unwrap_or("index.js")
            };
            let wit = probe_first(
                source_dir,
                &["wit", "cordis-plugin.wit", "wit/cordis-plugin.wit"],
                false,
            )
            .unwrap_or("wit");
            vec![
                "jco".into(),
                "componentize".into(),
                entry.into(),
                "--wit".into(),
                wit.into(),
                "--world-name".into(),
                "plugin".into(),
                "-o".into(),
                out,
            ]
        }
        PluginToolchain::C | PluginToolchain::Cpp => {
            let is_cpp = toolchain == PluginToolchain::Cpp;
            let (compiler, candidates, exts, fallback): (&str, &[&str], &[&str], &str) = if is_cpp {
                (
                    "clang++",
                    &[
                        "src/plugin.cpp",
                        "src/main.cpp",
                        "plugin.cpp",
                        "main.cpp",
                        "src/plugin.cc",
                        "plugin.cc",
                    ],
                    &["cpp", "cc", "cxx"],
                    "plugin.cpp",
                )
            } else {
                (
                    "clang",
                    &["src/plugin.c", "src/main.c", "plugin.c", "main.c"],
                    &["c"],
                    "plugin.c",
                )
            };
            if let Some(entry) = probe_first(source_dir, candidates, true)
                .map(str::to_string)
                .or_else(|| find_first_with_exts(source_dir, exts))
            {
                let opt = if release { "-O2" } else { "-O0" };
                vec![
                    compiler.into(),
                    format!("--target={target}"),
                    opt.into(),
                    "-o".into(),
                    out,
                    entry,
                ]
            } else if source_dir.join("CMakeLists.txt").is_file() {
                let mut argv = vec!["cmake".into(), "--build".into(), "build".into()];
                if release {
                    argv.extend(["--config".into(), "Release".into()]);
                }
                argv
            } else if source_dir.join("Makefile").is_file() {
                vec!["make".into()]
            } else {
                let opt = if release { "-O2" } else { "-O0" };
                vec![
                    compiler.into(),
                    format!("--target={target}"),
                    opt.into(),
                    "-o".into(),
                    out,
                    fallback.into(),
                ]
            }
        }
    }
}

/// Returns an actionable installation/configuration hint when a compiler binary is missing.
pub fn missing_toolchain_hint(program: &str, toolchain: PluginToolchain) -> &'static str {
    match program {
        "cargo" => "install Rust (https://rustup.rs) and run `rustup target add wasm32-wasip2`",
        "tinygo" => "install TinyGo (https://tinygo.org) or set an explicit `build: [...]` argv",
        "componentize-py" => {
            "install `componentize-py` (`pip install componentize-py`) or set `build: [...]`"
        }
        "jco" => {
            "install `@bytecodealliance/jco` (`npm i -g @bytecodealliance/jco`) or set `build: [...]`"
        }
        "clang" | "clang++" => {
            "install WASI SDK / LLVM clang or set an explicit `build: [...]` argv"
        }
        "cmake" => "install CMake with a WASI toolchain or set an explicit `build: [...]` argv",
        "make" => "install GNU Make or set an explicit `build: [...]` argv",
        _ => match toolchain {
            PluginToolchain::Rust | PluginToolchain::Auto => {
                "ensure the Rust build binary is on PATH"
            }
            PluginToolchain::Go => "ensure TinyGo or your Go build binary is on PATH",
            PluginToolchain::Python => {
                "ensure `componentize-py` or your Python build binary is on PATH"
            }
            PluginToolchain::Js | PluginToolchain::Ts => {
                "ensure `jco` or your JS/TS build binary is on PATH"
            }
            PluginToolchain::C | PluginToolchain::Cpp => {
                "ensure `clang`/`clang++` or your C/C++ build binary is on PATH"
            }
        },
    }
}

/// Returns the default lowercase source extensions watched for `toolchain` (always includes `"wit"`).
pub const fn preset_watch_extensions(toolchain: PluginToolchain) -> &'static [&'static str] {
    match toolchain {
        PluginToolchain::Auto | PluginToolchain::Rust => &["rs", "wit"],
        PluginToolchain::Go => &["go", "wit"],
        PluginToolchain::Python => &["py", "pyi", "wit"],
        PluginToolchain::Js => &["js", "mjs", "cjs", "wit"],
        PluginToolchain::Ts => &["ts", "mts", "cts", "js", "mjs", "cjs", "wit"],
        PluginToolchain::C => &["c", "h", "wit"],
        PluginToolchain::Cpp => &["cpp", "cc", "cxx", "c", "h", "hpp", "hh", "hxx", "wit"],
    }
}

/// Returns the exact manifest/project filenames watched for `toolchain`.
pub const fn preset_watch_filenames(toolchain: PluginToolchain) -> &'static [&'static str] {
    match toolchain {
        PluginToolchain::Auto | PluginToolchain::Rust => &["Cargo.toml", "Cargo.lock"],
        PluginToolchain::Go => &["go.mod", "go.sum"],
        PluginToolchain::Python => &["pyproject.toml", "requirements.txt"],
        PluginToolchain::Js => &["package.json"],
        PluginToolchain::Ts => &["package.json", "tsconfig.json"],
        PluginToolchain::C | PluginToolchain::Cpp => &["CMakeLists.txt", "Makefile"],
    }
}

fn probe_first<'a>(source_dir: &Path, candidates: &[&'a str], files_only: bool) -> Option<&'a str> {
    candidates.iter().copied().find(|c| {
        let p = source_dir.join(c);
        if files_only { p.is_file() } else { p.exists() }
    })
}

fn find_first_with_exts(source_dir: &Path, exts: &[&str]) -> Option<String> {
    for (prefix, dir) in [
        ("", source_dir.to_path_buf()),
        ("src/", source_dir.join("src")),
    ] {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut names: Vec<String> = entries
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                let ext = p.is_file().then(|| p.extension()?.to_str()).flatten()?;
                exts.iter()
                    .any(|w| ext.eq_ignore_ascii_case(w))
                    .then(|| p.file_name()?.to_str().map(|n| format!("{prefix}{n}")))?
            })
            .collect();
        names.sort_unstable();
        if let Some(first) = names.into_iter().next() {
            return Some(first);
        }
    }
    None
}
