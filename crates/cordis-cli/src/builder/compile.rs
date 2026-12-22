use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Instant;

use cordis_core::integrity::MlDsa65SecretKey;
use cordis_package_wasm::{
    WasmPluginManifest, WasmSignatureEnvelope, encode_postcard, validate_wasm_component_header,
};
use futures_util::stream::{self, StreamExt};
use tokio::process::Command;

use super::cargo_gate::{
    MAX_CARGO_TOML_BYTES, parse_cargo_lib_or_package_name, validate_rust_plugin_source,
};
use super::toolchain::{
    LOCAL_JCO_BIN, go_bindings_need_generation, missing_toolchain_hint, probe_wit_path,
    validate_polyglot_toolchain_entries,
};
use super::types::{
    BuildError, BuildRunOptions, BuildSummary, PluginBuildOutcome, PluginBuildSuccess,
    ResolvedPluginBuild, default_build_concurrency, load_plugin_builds_from_file,
    next_cordis_tmp_name, resolve_relative_path,
};
use crate::cli::BuildOptions;
use crate::config::{
    PluginPolicyError, PluginToolchain, WASM_MANIFEST_SIDECAR_EXT, validate_wasm_plugin_path,
};
use crate::integrity_cli::load_secret_key_async;

/// Ambient compiler/runtime hook environment variables stripped from all preset builds so
/// untrusted or hostile wrapper hooks cannot hijack compilation.
const DANGEROUS_PRESET_ENV_VARS: &[&str] = &[
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "NODE_OPTIONS",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "GOFLAGS",
    "CC",
    "CXX",
    "MAKEFLAGS",
    "CMAKE_TOOLCHAIN_FILE",
];

const MAX_WIT_DIR_SCAN_ENTRIES: usize = 256;

fn is_allowed_preset_compiler(program: &str) -> bool {
    matches!(
        program,
        "cargo"
            | "tinygo"
            | "wit-bindgen-go"
            | "componentize-py"
            | "jco"
            | "tsc"
            | "wit-bindgen"
            | "clang"
            | "clang++"
    )
}

fn polyglot_policy_error(
    source_dir: &Path,
    plugin_id: &str,
    reason: impl Into<String>,
) -> BuildError {
    BuildError::Policy(PluginPolicyError {
        path: format!("{plugin_id} ({})", source_dir.display()),
        reason: reason.into(),
    })
}

fn ensure_contained_if_present(
    source_dir: &Path,
    root_canon: &Path,
    plugin_id: &str,
    rel: &str,
    label: &str,
) -> Result<(), BuildError> {
    let path = Path::new(rel);
    let escapes = path.is_absolute()
        || path.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        });
    if escapes {
        return Err(polyglot_policy_error(
            source_dir,
            plugin_id,
            format!("{label} `{rel}` escapes plugin source directory"),
        ));
    }
    let candidate = source_dir.join(rel);
    if std::fs::symlink_metadata(&candidate).is_err() {
        return Ok(());
    }
    let canon = std::fs::canonicalize(&candidate).map_err(|err| {
        polyglot_policy_error(
            source_dir,
            plugin_id,
            format!("failed to resolve {label} `{rel}` before build: {err}"),
        )
    })?;
    if !canon.starts_with(root_canon) {
        return Err(polyglot_policy_error(
            source_dir,
            plugin_id,
            format!("{label} `{rel}` resolves outside plugin source directory"),
        ));
    }
    Ok(())
}

/// Fail-closed, zero-regex pre-build security gate for all polyglot preset builds.
fn validate_polyglot_plugin_source(
    spec: &ResolvedPluginBuild,
    steps: &[Vec<String>],
) -> Result<(), BuildError> {
    for step in steps {
        let Some(program) = step.first() else {
            return Err(polyglot_policy_error(
                &spec.source_dir,
                &spec.id,
                "preset build step cannot be empty",
            ));
        };
        let is_allowed_local_jco = program == LOCAL_JCO_BIN
            && matches!(spec.toolchain, PluginToolchain::Js | PluginToolchain::Ts);
        if !is_allowed_local_jco
            && (program.contains('/')
                || program.contains('\\')
                || !is_allowed_preset_compiler(program))
        {
            return Err(polyglot_policy_error(
                &spec.source_dir,
                &spec.id,
                format!(
                    "preset build command {program:?} is not an allowed host compiler binary; \
                     set an explicit `build: [...]` command in cordis.yml for custom build tools"
                ),
            ));
        }
    }

    let root_canon = std::fs::canonicalize(&spec.source_dir).map_err(|err| {
        polyglot_policy_error(
            &spec.source_dir,
            &spec.id,
            format!("failed to canonicalize plugin source directory before build: {err}"),
        )
    })?;
    if !root_canon.is_dir() {
        return Err(polyglot_policy_error(
            &spec.source_dir,
            &spec.id,
            "plugin source path is not a directory",
        ));
    }

    let check = |rel: &str, label: &str| {
        ensure_contained_if_present(&spec.source_dir, &root_canon, &spec.id, rel, label)
    };

    if steps
        .iter()
        .any(|step| step.first().map(String::as_str) == Some(LOCAL_JCO_BIN))
    {
        check(LOCAL_JCO_BIN, "local jco binary")?;
    }

    let probed_wit = probe_wit_path(&spec.source_dir);
    check(&probed_wit, "WIT path")?;
    for rel in ["wit", "cordis-plugin.wit", "wit/cordis-plugin.wit"] {
        check(rel, "WIT path")?;
    }
    let wit_dir = spec.source_dir.join("wit");
    if wit_dir.is_dir() {
        let entries = std::fs::read_dir(&wit_dir).map_err(|err| {
            polyglot_policy_error(
                &spec.source_dir,
                &spec.id,
                format!("failed to inspect `wit/` directory before build: {err}"),
            )
        })?;
        for (count, entry_res) in entries.enumerate() {
            if count >= MAX_WIT_DIR_SCAN_ENTRIES {
                return Err(polyglot_policy_error(
                    &spec.source_dir,
                    &spec.id,
                    format!(
                        "`wit/` directory exceeded maximum entry limit ({MAX_WIT_DIR_SCAN_ENTRIES})"
                    ),
                ));
            }
            let entry = entry_res.map_err(|err| {
                polyglot_policy_error(
                    &spec.source_dir,
                    &spec.id,
                    format!("failed to read entry in `wit/` directory: {err}"),
                )
            })?;
            check(
                &format!("wit/{}", entry.file_name().to_string_lossy()),
                "WIT entry",
            )?;
        }
    }
    check("src", "source subdirectory")?;
    validate_polyglot_toolchain_entries(spec, &check)
}

/// Validates and atomically writes `bytes` to `dest` (`.wasm` only, 8-byte Component Model
/// header `\0asm\x0d\x00\x01\x00` required; core WebAssembly modules rejected).
///
/// Writes to a `.cordis-<12 hex>.tmp` staging file in `dest`'s parent directory (automatically
/// ignored by `cordis-fs` watchers) and atomically renames it into place so `WasmHmr` observes
/// a complete, rollback-safe `.wasm` artifact.
pub async fn atomic_write_wasm(dest: &Path, bytes: &[u8]) -> Result<(), BuildError> {
    let dest_str = dest.to_string_lossy();
    validate_wasm_plugin_path(&dest_str)?;

    if let Err(err) = validate_wasm_component_header(Some(dest), bytes) {
        return Err(BuildError::InvalidArtifact {
            plugin_id: dest_str.into_owned(),
            path: dest.to_path_buf(),
            reason: err.to_string(),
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

    let mut steps: Vec<Vec<String>> = spec
        .command_steps()
        .into_iter()
        .map(<[String]>::to_vec)
        .collect();
    if steps.is_empty() {
        return Err(BuildError::Config(format!(
            "plugin {:?} has an empty build command argv",
            spec.id
        )));
    }
    // During `cordis dev`, a `.wit` edit may make existing Go bindings stale after startup.
    if spec.uses_preset_build
        && spec.toolchain == PluginToolchain::Go
        && !steps
            .iter()
            .any(|s| s.first().map(String::as_str) == Some("wit-bindgen-go"))
    {
        let wit_path = probe_wit_path(&spec.source_dir);
        if go_bindings_need_generation(&spec.source_dir, &wit_path) {
            steps.insert(
                0,
                vec![
                    "wit-bindgen-go".to_string(),
                    "generate".to_string(),
                    "--world".to_string(),
                    spec.world.clone(),
                    "--out".to_string(),
                    "internal/gen".to_string(),
                    wit_path,
                ],
            );
        }
    }

    for step in &steps {
        let Some(program) = step.first() else {
            return Err(BuildError::Config(format!(
                "plugin {:?} has an empty build command step",
                spec.id
            )));
        };
        if program.trim().is_empty() {
            return Err(BuildError::Config(format!(
                "plugin {:?} build command program (argv[0]) cannot be empty",
                spec.id
            )));
        }
    }

    // Fail-closed pre-build security gate for all preset builds.
    if spec.uses_preset_build {
        validate_polyglot_plugin_source(spec, &steps)?;
    }

    if let Some(dir) = spec
        .output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        tokio::fs::create_dir_all(dir).await.map_err(|err| {
            BuildError::Io(format!(
                "failed to create output directory {}: {err}",
                dir.display()
            ))
        })?;
    }

    let started = Instant::now();
    for step in &steps {
        let program = &step[0];
        let mut cmd = Command::new(program);
        cmd.args(&step[1..])
            .current_dir(&spec.source_dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if spec.uses_preset_build || spec.uses_default_cargo {
            for var in DANGEROUS_PRESET_ENV_VARS {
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
        if !spec.uses_build_dir_discovery || tokio::fs::try_exists(art).await.unwrap_or(false) {
            art.clone()
        } else {
            discover_build_dir_wasm_artifact(spec).await?
        }
    } else if spec.uses_default_cargo {
        discover_cargo_wasm_artifact(spec).await?
    } else if spec.uses_build_dir_discovery {
        discover_build_dir_wasm_artifact(spec).await?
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

    if let Err(err) = validate_wasm_component_header(Some(&produced_path), &bytes) {
        return Err(BuildError::InvalidArtifact {
            plugin_id: spec.id.clone(),
            path: produced_path,
            reason: err.to_string(),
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

async fn discover_build_dir_wasm_artifact(
    spec: &ResolvedPluginBuild,
) -> Result<PathBuf, BuildError> {
    let build_dir = spec.source_dir.join("build");
    for candidate_stem in [
        spec.output_path
            .file_stem()
            .and_then(|s| s.to_str())
            .map(ToString::to_string),
        Some(spec.id.replace('-', "_")),
        Some(spec.id.clone()),
    ]
    .into_iter()
    .flatten()
    {
        let candidate = build_dir.join(format!("{candidate_stem}.wasm"));
        if tokio::fs::try_exists(&candidate).await.unwrap_or(false) {
            return Ok(candidate);
        }
    }

    if let Ok(mut entries) = tokio::fs::read_dir(&build_dir).await {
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
        path: build_dir,
        reason: "could not locate compiled .wasm artifact under build/; set `artifact` if your Makefile or CMakeLists.txt outputs to a custom path".to_string(),
    })
}

async fn discover_cargo_wasm_artifact(spec: &ResolvedPluginBuild) -> Result<PathBuf, BuildError> {
    let profile = if spec.release { "release" } else { "debug" };
    let crate_name = read_cargo_lib_or_package_name(&spec.source_dir.join("Cargo.toml")).await;
    let target_roots = collect_cargo_target_roots(&spec.source_dir).await;

    for target_root in &target_roots {
        let target_dir = target_root.join(&spec.target).join(profile);
        if let Some(ref name) = crate_name {
            let candidate = target_dir.join(format!("{}.wasm", name.replace('-', "_")));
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
    }

    if tokio::fs::try_exists(&spec.output_path)
        .await
        .unwrap_or(false)
    {
        return Ok(spec.output_path.clone());
    }

    let primary_target_dir = target_roots
        .first()
        .cloned()
        .unwrap_or_else(|| spec.source_dir.join("target"))
        .join(&spec.target)
        .join(profile);
    Err(BuildError::InvalidArtifact {
        plugin_id: spec.id.clone(),
        path: primary_target_dir,
        reason: "could not locate compiled .wasm artifact in Cargo target directory; set `artifact` if your crate outputs to a custom path".to_string(),
    })
}

async fn collect_cargo_target_roots(source_dir: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut push_unique = |root: PathBuf| {
        if !roots.iter().any(|existing| existing == &root) {
            roots.push(root);
        }
    };

    if let Some(raw_target_dir) = std::env::var_os("CARGO_TARGET_DIR")
        && !raw_target_dir.is_empty()
    {
        push_unique(resolve_relative_path(
            source_dir,
            Path::new(&raw_target_dir),
        ));
    }

    push_unique(source_dir.join("target"));

    for ancestor in source_dir.ancestors().skip(1) {
        let manifest_path = ancestor.join("Cargo.toml");
        if is_cargo_workspace_manifest(&manifest_path).await {
            push_unique(ancestor.join("target"));
            break;
        }
    }

    roots
}

async fn is_cargo_workspace_manifest(manifest_path: &Path) -> bool {
    let Ok(meta) = tokio::fs::metadata(manifest_path).await else {
        return false;
    };
    if !meta.is_file() || meta.len() > MAX_CARGO_TOML_BYTES {
        return false;
    }
    let Ok(content) = tokio::fs::read_to_string(manifest_path).await else {
        return false;
    };
    content
        .parse::<toml::Table>()
        .is_ok_and(|table| table.contains_key("workspace"))
}

/// Parses `[lib] name = "..."` or `[package] name = "..."` from `Cargo.toml` using `toml::Table`.
async fn read_cargo_lib_or_package_name(manifest_path: &Path) -> Option<String> {
    let meta = tokio::fs::metadata(manifest_path).await.ok()?;
    if !meta.is_file() || meta.len() > MAX_CARGO_TOML_BYTES {
        return None;
    }
    let content = tokio::fs::read_to_string(manifest_path).await.ok()?;
    parse_cargo_lib_or_package_name(&content)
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
        world: options.world.clone(),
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
