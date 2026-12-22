use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Instant;

use cordis_core::integrity::MlDsa65SecretKey;
use cordis_package_wasm::{WasmPluginManifest, WasmSignatureEnvelope, encode_postcard};
use futures_util::stream::{self, StreamExt};
use tokio::process::Command;

use super::toolchain::missing_toolchain_hint;
use super::types::{
    BuildError, BuildRunOptions, BuildSummary, PluginBuildOutcome, PluginBuildSuccess,
    ResolvedPluginBuild, default_build_concurrency, load_plugin_builds_from_file,
    next_cordis_tmp_name,
};
use crate::cli::BuildOptions;
use crate::config::{
    PluginPolicyError, PluginToolchain, WASM_MANIFEST_SIDECAR_EXT, validate_wasm_plugin_path,
};
use crate::diagnostics::WASM_MAGIC_HEADER;
use crate::integrity_cli::load_secret_key_async;

/// Bounded upper limit for reading `Cargo.toml` during pre-build security validation (1 MiB).
const MAX_CARGO_TOML_BYTES: u64 = 1024 * 1024;

/// Ambient Cargo/rustc wrapper override environment variables stripped from default `cargo` builds
/// so untrusted or hostile wrapper hooks cannot hijack compilation.
const DANGEROUS_CARGO_ENV_VARS: &[&str] = &[
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
];

fn rust_policy_error(source_dir: &Path, plugin_id: &str, reason: impl Into<String>) -> BuildError {
    BuildError::Policy(PluginPolicyError {
        path: format!("{plugin_id} ({})", source_dir.display()),
        reason: reason.into(),
    })
}

/// Strips a TOML `#` line comment outside single- or double-quoted strings (zero regex, O(len)).
fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

/// Fail-closed, zero-regex, O(1)/bounded pre-build security gate for Rust WASM plugin sources.
///
/// Rejects host-execution and build-hijacking vectors before spawning any compiler process:
/// - `.cargo/config.toml` or `.cargo/config` inside `source_dir`
/// - `build.rs` inside `source_dir` (unless `[package]` explicitly sets `build = false`)
/// - Explicit `build = "..."` script path under `[package]` in `Cargo.toml`
/// - `proc-macro = true` or `proc_macro = true` under `[lib]` in `Cargo.toml`
pub fn validate_rust_plugin_source(source_dir: &Path, plugin_id: &str) -> Result<(), BuildError> {
    for rel in [".cargo/config.toml", ".cargo/config"] {
        if std::fs::symlink_metadata(source_dir.join(rel)).is_ok() {
            return Err(rust_policy_error(
                source_dir,
                plugin_id,
                format!(
                    "Rust plugin source contains forbidden `{rel}`; project-local Cargo config files are disallowed to prevent linker/rustc-wrapper/rustflags hijacking"
                ),
            ));
        }
    }

    let mut build_script_disabled = false;
    let cargo_toml_path = source_dir.join("Cargo.toml");
    if std::fs::symlink_metadata(&cargo_toml_path).is_ok() {
        let meta = std::fs::metadata(&cargo_toml_path).map_err(|err| {
            rust_policy_error(
                source_dir,
                plugin_id,
                format!("failed to inspect Cargo.toml before build: {err}"),
            )
        })?;
        if meta.len() > MAX_CARGO_TOML_BYTES {
            return Err(rust_policy_error(
                source_dir,
                plugin_id,
                format!(
                    "Cargo.toml exceeds maximum allowed size ({} > {MAX_CARGO_TOML_BYTES} bytes)",
                    meta.len()
                ),
            ));
        }
        let content = std::fs::read_to_string(&cargo_toml_path).map_err(|err| {
            rust_policy_error(
                source_dir,
                plugin_id,
                format!("failed to read Cargo.toml before build: {err}"),
            )
        })?;

        let mut section = "";
        for raw_line in content.lines() {
            let line = strip_toml_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim();
                continue;
            }
            let Some((raw_key, raw_val)) = line.split_once('=') else {
                continue;
            };
            let key = raw_key.trim();
            let val = raw_val.trim();

            let is_package_build = (section == "package" && key == "build")
                || (section.is_empty() && key == "package.build");
            if is_package_build {
                if val == "false" {
                    build_script_disabled = true;
                } else if val == "true" {
                    build_script_disabled = false;
                } else {
                    return Err(rust_policy_error(
                        source_dir,
                        plugin_id,
                        format!(
                            "Cargo.toml declares an explicit build script (`build = {val}`); Cargo build scripts are forbidden for WASM plugins"
                        ),
                    ));
                }
            }

            let is_lib_proc_macro = (section == "lib"
                && (key == "proc-macro" || key == "proc_macro"))
                || (section.is_empty() && (key == "lib.proc-macro" || key == "lib.proc_macro"));
            if is_lib_proc_macro && val == "true" {
                return Err(rust_policy_error(
                    source_dir,
                    plugin_id,
                    "Cargo.toml enables `proc-macro = true` under [lib]; procedural macro crates are forbidden for WASM plugins",
                ));
            }
        }
    }

    if !build_script_disabled && std::fs::symlink_metadata(source_dir.join("build.rs")).is_ok() {
        return Err(rust_policy_error(
            source_dir,
            plugin_id,
            "Rust plugin source contains `build.rs` without `build = false` under [package]; Cargo build scripts are forbidden for WASM plugins",
        ));
    }

    Ok(())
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
    let secret_key = secret_key.clone();
    let wasm_bytes = wasm_bytes.to_vec();
    let display_path = wasm_path.display().to_string();
    let sig_bytes = tokio::task::spawn_blocking(move || {
        let envelope =
            WasmSignatureEnvelope::sign(&secret_key, &wasm_bytes, plugin_name).map_err(|err| {
                BuildError::Io(format!(
                    "failed to sign WASM artifact {display_path}: {err}"
                ))
            })?;
        envelope.to_postcard().map_err(|err| {
            BuildError::Io(format!(
                "failed to encode ML-DSA-65 signature envelope for {display_path}: {err}"
            ))
        })
    })
    .await
    .map_err(|err| {
        BuildError::Io(format!(
            "WASM signature task panicked for {}: {err}",
            wasm_path.display()
        ))
    })??;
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

    // Fail-closed pre-build security gate for Rust plugin builds.
    let has_cargo_toml = spec.source_dir.join("Cargo.toml").is_file();
    let is_rust_build = matches!(spec.toolchain, PluginToolchain::Rust)
        || (matches!(spec.toolchain, PluginToolchain::Auto) && has_cargo_toml);
    if is_rust_build && (spec.uses_default_cargo || has_cargo_toml) {
        validate_rust_plugin_source(&spec.source_dir, &spec.id)?;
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
    if spec.uses_default_cargo {
        for var in DANGEROUS_CARGO_ENV_VARS {
            cmd.env_remove(var);
        }
    }

    let output = cmd.output().await.map_err(|err| {
        let message = if err.kind() == std::io::ErrorKind::NotFound {
            let hint = missing_toolchain_hint(program, spec.toolchain);
            format!("{err} (toolchain `{}`: {hint})", spec.toolchain)
        } else {
            err.to_string()
        };
        BuildError::Spawn {
            plugin_id: spec.id.clone(),
            program: program.clone(),
            message,
        }
    })?;

    if !output.status.success() {
        return Err(BuildError::CompileFailed {
            plugin_id: spec.id.clone(),
            exit_code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }

    let loaded_plugin_key = if signing_key.is_none() {
        match spec.sign_key_path.as_deref() {
            Some(key_path) => Some(
                load_secret_key_async(key_path)
                    .await
                    .map_err(BuildError::Config)?,
            ),
            None => None,
        }
    } else {
        None
    };
    let effective_key = signing_key.or(loaded_plugin_key.as_ref());

    let bytes_written = finalize_wasm_artifact(spec, effective_key).await?;

    Ok(PluginBuildSuccess {
        plugin_id: spec.id.clone(),
        output_path: spec.output_path.clone(),
        duration: started.elapsed(),
        bytes_written,
    })
}

/// Atomically writes a minimal binary `postcard` sidecar manifest (`<output>.wasm.postcard`)
/// containing [`WasmPluginManifest::new(plugin_id)`] whenever `plugin_id` differs from the
/// `.wasm` output file stem and no sidecar manifest (`<output>.wasm.postcard` or
/// `<stem>.manifest.postcard`) already exists on disk.
async fn atomic_write_wasm_manifest_sidecar_if_needed(
    wasm_path: &Path,
    plugin_id: &str,
) -> Result<Option<PathBuf>, BuildError> {
    let trimmed_id = plugin_id.trim();
    if trimmed_id.is_empty() {
        return Ok(None);
    }
    let output_stem = wasm_path.file_stem().and_then(|s| s.to_str());
    if output_stem == Some(trimmed_id) {
        return Ok(None);
    }

    let mut appended = wasm_path.as_os_str().to_os_string();
    appended.push(".");
    appended.push(WASM_MANIFEST_SIDECAR_EXT);
    let direct_path = PathBuf::from(appended);
    if tokio::fs::try_exists(&direct_path).await.unwrap_or(false) {
        return Ok(None);
    }

    if let Some(stem) = output_stem {
        let alt_path =
            wasm_path.with_file_name(format!("{stem}.manifest.{WASM_MANIFEST_SIDECAR_EXT}"));
        if tokio::fs::try_exists(&alt_path).await.unwrap_or(false) {
            return Ok(None);
        }
    }

    let manifest = WasmPluginManifest::new(trimmed_id);
    let bytes = encode_postcard(&manifest).map_err(|err| {
        BuildError::Io(format!(
            "failed to encode postcard manifest sidecar for {}: {err}",
            wasm_path.display()
        ))
    })?;
    atomic_write_bytes(&direct_path, &bytes, "WASM manifest sidecar").await?;
    Ok(Some(direct_path))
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

    // Write the minimal binary `postcard` sidecar manifest (when `spec.id` differs from the
    // output file stem and no user-authored sidecar exists) and detached `.wasm.sig` sidecar
    // atomically BEFORE replacing the `.wasm` artifact so hot-reload watchers and `--wasm`
    // preloads never observe a `.wasm` binary with missing/stale identity or signature metadata.
    atomic_write_wasm_manifest_sidecar_if_needed(&spec.output_path, &spec.id).await?;
    if let Some(secret_key) = signing_key {
        atomic_write_wasm_signature(&spec.output_path, &bytes, secret_key, Some(spec.id.clone()))
            .await?;
    }

    let same_file = if produced_path == spec.output_path {
        true
    } else {
        let produced_canon = tokio::fs::canonicalize(&produced_path)
            .await
            .unwrap_or_else(|_| produced_path.clone());
        let output_canon = tokio::fs::canonicalize(&spec.output_path)
            .await
            .unwrap_or_else(|_| spec.output_path.clone());
        produced_canon == output_canon
    };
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

    if let Some(crate_name) =
        read_cargo_lib_or_package_name(&spec.source_dir.join("Cargo.toml")).await
    {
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
async fn read_cargo_lib_or_package_name(manifest_path: &Path) -> Option<String> {
    let content = tokio::fs::read_to_string(manifest_path).await.ok()?;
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

/// Executes `cordis build [path]`, compiling all declared source plugins in parallel,
/// optionally signing them with `--sign-key`, printing status/diagnostics, and returning
/// an exit code (`0` on success, `1` on failure).
pub async fn run_build(
    options: &BuildOptions,
    env_map: &BTreeMap<String, String>,
) -> Result<i32, BuildError> {
    let signing_key = match options.sign_key.as_deref() {
        Some(key_path) => {
            let sk = load_secret_key_async(Path::new(key_path))
                .await
                .map_err(BuildError::Config)?;
            Some(Arc::new(sk))
        }
        None => None,
    };
    let run_opts = BuildRunOptions {
        release: options.release,
        target: options.target.clone(),
        jobs: options.jobs,
        sign_key: options.sign_key.clone(),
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
