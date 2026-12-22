use std::path::{Path, PathBuf};

use cordis_core::Context;
use cordis_package_wasm::WasmPluginManifest;
use futures_util::future::join_all;
use url::Url;

use super::errors::{StartupErrorKind, io_err, is_not_found_message, startup_io_err};
use super::runtime::PreloadedWasmPlugin;
use crate::config::{find_wasm_sidecar_manifest, load_wasm_manifest_file};
use crate::ipc::IpcError;

pub(super) fn canonicalize_best_effort(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

pub(super) fn resolve_base_url(base_url: Option<&str>) -> Result<Url, IpcError> {
    match base_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) if cordis_fs::is_url(raw) => Url::parse(raw).map_err(|err| {
            io_err(
                std::io::ErrorKind::InvalidInput,
                format!("invalid base URL {raw:?}: {err}"),
            )
        }),
        Some(raw) => {
            let path = Path::new(raw);
            let abs = if path.is_absolute() {
                path.to_path_buf()
            } else {
                std::env::current_dir().map_err(IpcError::Io)?.join(path)
            };
            Url::from_directory_path(&abs).map_err(|()| {
                io_err(
                    std::io::ErrorKind::InvalidInput,
                    format!("failed to convert base directory {:?} to file:// URL", abs),
                )
            })
        }
        None => {
            let cwd = std::env::current_dir().map_err(IpcError::Io)?;
            Url::from_directory_path(&cwd).map_err(|()| {
                io_err(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "failed to convert working directory {:?} to file:// URL",
                        cwd
                    ),
                )
            })
        }
    }
}

pub(super) fn resolve_wasm_plugin_path(
    specifier: &str,
    workspace_root: Option<&Path>,
) -> Result<PathBuf, IpcError> {
    let without_frag = specifier.split('#').next().unwrap_or(specifier);
    let clean = without_frag
        .split('?')
        .next()
        .unwrap_or(without_frag)
        .trim();
    if clean.starts_with("file://") {
        let parsed = Url::parse(clean).map_err(|err| {
            io_err(
                std::io::ErrorKind::InvalidInput,
                format!("invalid --wasm file URL {specifier:?}: {err}"),
            )
        })?;
        return parsed.to_file_path().map_err(|()| {
            io_err(
                std::io::ErrorKind::InvalidInput,
                format!("invalid --wasm file URL {specifier:?}"),
            )
        });
    }
    let path = Path::new(clean);
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else if let Some(root) = workspace_root {
        Ok(root.join(path))
    } else {
        Ok(path.to_path_buf())
    }
}

pub(super) fn boot_concurrency() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .max(1)
}

pub(super) fn resolve_preload_manifest(
    specifier: &str,
    resolved_wasm_path: &Path,
    explicit_manifest: Option<&str>,
    cli_inject: &[String],
    workspace_root: Option<&Path>,
) -> Result<WasmPluginManifest, IpcError> {
    let mut manifest = if let Some(explicit) = explicit_manifest {
        let manifest_path = resolve_wasm_plugin_path(explicit, workspace_root)?;
        load_wasm_manifest_file(&manifest_path).map_err(|err| {
            if is_not_found_message(&err.to_ascii_lowercase()) {
                startup_io_err(
                    std::io::ErrorKind::NotFound,
                    StartupErrorKind::MissingManifest {
                        path: explicit.to_string(),
                    },
                    err,
                )
            } else {
                io_err(std::io::ErrorKind::InvalidInput, err)
            }
        })?
    } else if let Some(sidecar_path) = find_wasm_sidecar_manifest(resolved_wasm_path) {
        load_wasm_manifest_file(&sidecar_path).map_err(|err| {
            if is_not_found_message(&err.to_ascii_lowercase()) {
                startup_io_err(
                    std::io::ErrorKind::NotFound,
                    StartupErrorKind::MissingManifest {
                        path: sidecar_path.display().to_string(),
                    },
                    err,
                )
            } else {
                io_err(std::io::ErrorKind::InvalidInput, err)
            }
        })?
    } else {
        let stem = resolved_wasm_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(specifier);
        WasmPluginManifest::new(stem)
    };

    if manifest.name.trim().is_empty() {
        manifest.name = resolved_wasm_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(specifier)
            .to_owned();
    }

    for service in cli_inject {
        let trimmed = service.trim();
        if !trimmed.is_empty() {
            manifest.inject.insert(trimmed.to_owned());
        }
    }

    manifest.validate().map_err(|err| {
        io_err(
            std::io::ErrorKind::InvalidInput,
            format!("invalid manifest for --wasm plugin {specifier:?}: {err}"),
        )
    })?;
    Ok(manifest)
}

pub(super) async fn dispose_preloaded_and_root(preloaded: &[PreloadedWasmPlugin], ctx: &Context) {
    let _ = join_all(preloaded.iter().map(|plugin| plugin.fiber.dispose())).await;
    let _ = ctx.fiber().dispose().await;
}
