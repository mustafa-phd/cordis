#[cfg(not(target_arch = "wasm32"))]
use std::collections::BTreeMap;

use serde::Serialize;

#[cfg(not(target_arch = "wasm32"))]
use super::WASM_MAGIC_HEADER;
#[cfg(not(target_arch = "wasm32"))]
use super::check::{
    resolve_config_file_with_mode, resolve_plugin_disk_path, validate_interpolated_config_value,
};
use crate::cli::DoctorOptions;
#[cfg(not(target_arch = "wasm32"))]
use crate::config::DEFAULT_WASM_BUILD_TARGET;

// ---------------------------------------------------------------------------
// `cordis doctor`
// ---------------------------------------------------------------------------

/// Status of an individual `cordis doctor` diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

impl CheckStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

/// Single check item emitted by `cordis doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
    pub fix: Option<String>,
}

/// Aggregated report produced by `cordis doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorReport {
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    pub fn has_failures(&self) -> bool {
        self.checks.iter().any(|c| c.status == CheckStatus::Fail)
    }

    pub fn counts(&self) -> (usize, usize, usize) {
        let mut pass = 0;
        let mut warn = 0;
        let mut fail = 0;
        for c in &self.checks {
            match c.status {
                CheckStatus::Pass => pass += 1,
                CheckStatus::Warn => warn += 1,
                CheckStatus::Fail => fail += 1,
            }
        }
        (pass, warn, fail)
    }
}

/// Builds a `cordis doctor` diagnostic check summarizing `.env` cascade loading,
/// parse warnings, and winning sources with sensitive values redacted.
pub fn build_env_doctor_check(
    result: Result<&crate::env_loader::CliEnvResult, &cordis_env::EnvError>,
) -> DoctorCheck {
    let name = "Environment (.env)".to_string();
    match result {
        Err(cordis_env::EnvError::NotFound(path)) => DoctorCheck {
            name,
            status: CheckStatus::Fail,
            detail: format!("explicit .env file not found: {path}"),
            fix: Some(format!(
                "Create {path} or pass a valid path via `--env-file <path>`."
            )),
        },
        Err(err) => DoctorCheck {
            name,
            status: CheckStatus::Fail,
            detail: format!("failed to load .env files: {err}"),
            fix: Some("Check file permissions and paths for your .env files.".to_string()),
        },
        Ok(env_res) if env_res.disabled => DoctorCheck {
            name,
            status: CheckStatus::Pass,
            detail: format!("skipped (--no-env; mode={})", env_res.mode),
            fix: None,
        },
        Ok(env_res) => {
            let mut parts = Vec::new();
            parts.push(format!("mode={}", env_res.mode));

            if env_res.loaded_files.is_empty() {
                parts.push("loaded=none".to_string());
            } else {
                parts.push(format!("loaded=[{}]", env_res.loaded_files.join(", ")));
            }

            if !env_res.loaded.file_keys.is_empty() {
                let mut entries = Vec::with_capacity(env_res.loaded.file_keys.len());
                for key in &env_res.loaded.file_keys {
                    let display_val = if cordis_env::is_sensitive_key(key) {
                        "[REDACTED]"
                    } else {
                        env_res.loaded.env.get(key).unwrap_or("")
                    };
                    let source = env_res
                        .loaded
                        .sources
                        .get(key)
                        .map(ToString::to_string)
                        .unwrap_or_else(|| "unknown".to_string());
                    entries.push(format!("{key}={display_val} ({source})"));
                }
                parts.push(format!("vars=[{}]", entries.join(", ")));
            }

            if !env_res.loaded.diagnostics.is_empty() {
                let warnings = env_res
                    .loaded
                    .diagnostics
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; ");
                parts.push(format!("warnings=[{warnings}]"));
                return DoctorCheck {
                    name,
                    status: CheckStatus::Warn,
                    detail: parts.join("; "),
                    fix: Some("Fix malformed lines in the reported .env file(s).".to_string()),
                };
            }

            DoctorCheck {
                name,
                status: CheckStatus::Pass,
                detail: parts.join("; "),
                fix: None,
            }
        }
    }
}

/// Runs non-destructive local health checks for `cordis doctor`.
pub fn run_doctor(options: &DoctorOptions) -> DoctorReport {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let temp_dir = std::env::temp_dir();
        let env_result = crate::env_loader::load_cli_env_for_config(&options.path, &options.env);
        let env_check = build_env_doctor_check(env_result.as_ref());
        let fallback_env: BTreeMap<String, String> = if env_result.is_ok() {
            BTreeMap::new()
        } else {
            std::env::vars().collect()
        };
        let env_map = match &env_result {
            Ok(env_res) => env_res.loaded.env.as_map(),
            Err(_) => &fallback_env,
        };
        let active_mode = match &env_result {
            Ok(env_res) => Some(env_res.mode.as_str()),
            Err(_) => options
                .env
                .mode
                .as_deref()
                .map(str::trim)
                .filter(|m| !m.is_empty()),
        };
        let mut report = run_doctor_internal(
            std::path::Path::new(&options.path),
            active_mode,
            env_map,
            &options.extra_plugins,
            &temp_dir,
            options.allow_unsigned_wasm,
            options.allow_unsigned_ledger,
            &options.trust_keys,
            &options.ledgers,
        );
        report.checks.insert(0, env_check);
        report
    }

    #[cfg(target_arch = "wasm32")]
    {
        DoctorReport {
            checks: vec![DoctorCheck {
                name: "Runtime environment".to_string(),
                status: CheckStatus::Warn,
                detail: format!(
                    "local filesystem checks for {} are unavailable on wasm32 targets",
                    options.path
                ),
                fix: Some("Run `cordis doctor` from the native CLI binary.".to_string()),
            }],
        }
    }
}

/// Runs `cordis doctor` with explicit config path, environment map, and IPC temp directory
/// using the default strict ML-DSA-65 verification policy.
#[cfg(not(target_arch = "wasm32"))]
pub fn run_doctor_with_env(
    config_path: &std::path::Path,
    env: &BTreeMap<String, String>,
    extra_plugins: &[String],
    temp_dir: &std::path::Path,
) -> DoctorReport {
    run_doctor_with_options(config_path, env, extra_plugins, temp_dir, false, &[], &[])
}

/// Runs `cordis doctor` with explicit trust policy, trusted ML-DSA-65 public keys, and optional
/// `postcard`-encoded BLAKE3 integrity ledger files to verify.
#[cfg(not(target_arch = "wasm32"))]
pub fn run_doctor_with_options(
    config_path: &std::path::Path,
    env: &BTreeMap<String, String>,
    extra_plugins: &[String],
    temp_dir: &std::path::Path,
    allow_unsigned_wasm: bool,
    trust_keys: &[String],
    ledgers: &[String],
) -> DoctorReport {
    run_doctor_with_options_and_mode(
        config_path,
        None,
        env,
        extra_plugins,
        temp_dir,
        allow_unsigned_wasm,
        trust_keys,
        ledgers,
    )
}

/// Runs `cordis doctor` with an optional mode overlay selector, explicit trust policy,
/// trusted ML-DSA-65 public keys, and optional `postcard`-encoded BLAKE3 integrity ledger files.
#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::too_many_arguments)]
pub fn run_doctor_with_options_and_mode(
    config_path: &std::path::Path,
    mode: Option<&str>,
    env: &BTreeMap<String, String>,
    extra_plugins: &[String],
    temp_dir: &std::path::Path,
    allow_unsigned_wasm: bool,
    trust_keys: &[String],
    ledgers: &[String],
) -> DoctorReport {
    run_doctor_internal(
        config_path,
        mode,
        env,
        extra_plugins,
        temp_dir,
        allow_unsigned_wasm,
        false,
        trust_keys,
        ledgers,
    )
}

#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::too_many_arguments)]
fn run_doctor_internal(
    config_path: &std::path::Path,
    mode: Option<&str>,
    env: &BTreeMap<String, String>,
    extra_plugins: &[String],
    temp_dir: &std::path::Path,
    allow_unsigned_wasm: bool,
    allow_unsigned_ledger: bool,
    trust_keys: &[String],
    ledgers: &[String],
) -> DoctorReport {
    let mut checks = Vec::new();
    let display_path = config_path.display().to_string();
    let base_dir = config_path.parent().filter(|p| !p.as_os_str().is_empty());

    // 1. Config file existence & readability probe.
    let config_readable = match std::fs::File::open(config_path) {
        Ok(file) => match file.metadata() {
            Ok(meta) if meta.is_dir() => {
                checks.push(DoctorCheck {
                    name: "Config file".to_string(),
                    status: CheckStatus::Fail,
                    detail: format!("cannot read {display_path}: Is a directory"),
                    fix: Some(format!("Check read permissions on {display_path}.")),
                });
                false
            }
            Ok(_) => {
                checks.push(DoctorCheck {
                    name: "Config file".to_string(),
                    status: CheckStatus::Pass,
                    detail: format!("{display_path} exists and is readable"),
                    fix: None,
                });
                true
            }
            Err(err) => {
                checks.push(DoctorCheck {
                    name: "Config file".to_string(),
                    status: CheckStatus::Fail,
                    detail: format!("cannot read {display_path}: {err}"),
                    fix: Some(format!("Check read permissions on {display_path}.")),
                });
                false
            }
        },
        Err(err) => {
            let fix = if err.kind() == std::io::ErrorKind::NotFound {
                format!("Create {display_path} or pass a custom path via `cordis doctor <path>`.")
            } else {
                format!("Check read permissions on {display_path}.")
            };
            checks.push(DoctorCheck {
                name: "Config file".to_string(),
                status: CheckStatus::Fail,
                detail: format!("cannot read {display_path}: {err}"),
                fix: Some(fix),
            });
            false
        }
    };

    // 2. Config validation (mode overlay resolution, YAML syntax, aliases, env interpolation, WASM plugin policy).
    let mut valid_wasm_plugins = Vec::new();
    let mut valid_wasm_plugin_ids = std::collections::HashMap::new();
    if config_readable {
        let check_cmd = match mode {
            Some(m) => format!("cordis check {display_path} --mode {m}"),
            None => format!("cordis check {display_path}"),
        };
        match resolve_config_file_with_mode(config_path, mode, env) {
            Ok(resolved) => {
                let overlay_paths: Vec<&str> = resolved
                    .layers
                    .iter()
                    .skip(1)
                    .map(|layer| layer.path.as_str())
                    .collect();
                let check_report = validate_interpolated_config_value(
                    &resolved.config_path,
                    &resolved.value,
                    resolved.interpolation_issues,
                    resolved.root_pos,
                    extra_plugins,
                );
                if check_report.is_ok() {
                    let detail = if overlay_paths.is_empty() {
                        format!(
                            "YAML syntax, aliases, env vars, and plugin policy are valid ({} WASM plugin(s))",
                            check_report.wasm_plugins.len()
                        )
                    } else {
                        format!(
                            "YAML syntax, aliases, env vars, and plugin policy are valid ({} WASM plugin(s); {} overlay(s): [{}])",
                            check_report.wasm_plugins.len(),
                            overlay_paths.len(),
                            overlay_paths.join(", ")
                        )
                    };
                    checks.push(DoctorCheck {
                        name: "Config validation".to_string(),
                        status: CheckStatus::Pass,
                        detail,
                        fix: None,
                    });
                    valid_wasm_plugins = check_report.wasm_plugins;
                    valid_wasm_plugin_ids = check_report.wasm_plugin_ids;
                } else {
                    let summary = check_report
                        .diagnostics
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("; ");
                    let detail = if overlay_paths.is_empty() {
                        summary
                    } else {
                        format!("{summary} (overlays: [{}])", overlay_paths.join(", "))
                    };
                    checks.push(DoctorCheck {
                        name: "Config validation".to_string(),
                        status: CheckStatus::Fail,
                        detail,
                        fix: Some(format!(
                            "Run `{check_cmd}` and resolve the reported configuration errors."
                        )),
                    });
                    valid_wasm_plugins = check_report.wasm_plugins;
                    valid_wasm_plugin_ids = check_report.wasm_plugin_ids;
                }
            }
            Err(diagnostics) => {
                let summary = diagnostics
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; ");
                checks.push(DoctorCheck {
                    name: "Config validation".to_string(),
                    status: CheckStatus::Fail,
                    detail: summary,
                    fix: Some(format!(
                        "Run `{check_cmd}` and resolve the reported configuration errors."
                    )),
                });
            }
        }
    } else {
        checks.push(DoctorCheck {
            name: "Config validation".to_string(),
            status: CheckStatus::Warn,
            detail: "skipped because config file could not be read".to_string(),
            fix: Some(format!(
                "Ensure {display_path} exists and re-run `cordis doctor`."
            )),
        });
    }

    // 2b. Load configured ML-DSA-65 trust store (if any `--trust-key` paths were supplied).
    let trust_store = match crate::integrity_cli::load_trust_store_from_paths(trust_keys, base_dir)
    {
        Ok(store) => {
            if !trust_keys.is_empty() {
                checks.push(DoctorCheck {
                    name: "ML-DSA-65 trust store".to_string(),
                    status: CheckStatus::Pass,
                    detail: format!(
                        "loaded {} trusted ML-DSA-65 public key(s) from {} path(s)",
                        store.len(),
                        trust_keys.len()
                    ),
                    fix: None,
                });
            }
            store
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "ML-DSA-65 trust store".to_string(),
                status: CheckStatus::Fail,
                detail: err,
                fix: Some(
                    "Verify `--trust-key` paths point to valid postcard-encoded ML-DSA-65 public keys or trust bundles."
                        .to_string(),
                ),
            });
            cordis_package_wasm::WasmTrustStore::new()
        }
    };

    // 3. Configured `.wasm` plugin files: Wasmtime component validation, BLAKE3 digest, and ML-DSA-65 signature.
    if valid_wasm_plugins.is_empty() {
        checks.push(DoctorCheck {
            name: "WASM plugins".to_string(),
            status: CheckStatus::Warn,
            detail: "no local .wasm plugin files configured".to_string(),
            fix: Some(
                "Add `.wasm` plugin paths to your configuration if you expect local WASM plugins."
                    .to_string(),
            ),
        });
    } else {
        #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
        let wasm_loader = cordis_package_wasm::WasmPluginLoader::with_defaults()
            .map(|l| l.with_trust_policy(cordis_package_wasm::WasmTrustPolicy::AllowUnsigned));
        for plugin in &valid_wasm_plugins {
            let resolved = resolve_plugin_disk_path(plugin, base_dir);
            let configured_id = valid_wasm_plugin_ids.get(plugin).map(String::as_str);
            checks.push(verify_wasm_plugin_file(
                plugin,
                configured_id,
                &resolved,
                allow_unsigned_wasm,
                &trust_store,
                #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
                wasm_loader.as_ref().ok(),
            ));
        }
    }

    // 4. Verify explicit `--ledger` files and any adjacent `<config>.ledger.postcard`.
    let mut ledger_paths: Vec<std::path::PathBuf> = ledgers
        .iter()
        .map(|raw| {
            let p = std::path::Path::new(raw);
            if p.is_absolute() {
                p.to_path_buf()
            } else if let Some(dir) = base_dir {
                dir.join(p)
            } else {
                p.to_path_buf()
            }
        })
        .collect();
    let mut adjacent_ledger = config_path.as_os_str().to_os_string();
    adjacent_ledger.push(".ledger.postcard");
    let adjacent_ledger_path = std::path::PathBuf::from(adjacent_ledger);
    if adjacent_ledger_path.is_file() && !ledger_paths.contains(&adjacent_ledger_path) {
        ledger_paths.push(adjacent_ledger_path);
    }
    for ledger_path in &ledger_paths {
        checks.push(verify_ledger_file(
            ledger_path,
            allow_unsigned_ledger,
            &trust_store,
        ));
    }

    // 5. Writability of the system temp directory used for supervisor IPC sockets.
    checks.push(verify_ipc_temp_dir(temp_dir));

    DoctorReport { checks }
}

#[cfg(not(target_arch = "wasm32"))]
fn verify_wasm_plugin_file(
    configured: &str,
    configured_id: Option<&str>,
    resolved: &std::path::Path,
    allow_unsigned_wasm: bool,
    trust_store: &cordis_package_wasm::WasmTrustStore,
    #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))] wasm_loader: Option<
        &cordis_package_wasm::WasmPluginLoader,
    >,
) -> DoctorCheck {
    let label = format!("WASM plugin ({configured})");
    let expected_plugin_name = configured_id
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            crate::config::find_wasm_sidecar_manifest(resolved)
                .and_then(|manifest_path| {
                    crate::config::load_wasm_manifest_file(&manifest_path).ok()
                })
                .map(|manifest| manifest.name)
                .filter(|name| !name.trim().is_empty())
        })
        .unwrap_or_else(|| {
            resolved
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(configured)
                .to_string()
        });
    let bytes = match std::fs::read(resolved) {
        Ok(b) => b,
        Err(err) => {
            return DoctorCheck {
                name: label,
                status: CheckStatus::Fail,
                detail: format!("cannot open {}: {err}", resolved.display()),
                fix: Some(format!(
                    "Verify the plugin path and build the component for `{DEFAULT_WASM_BUILD_TARGET}` (`cargo build --target {DEFAULT_WASM_BUILD_TARGET}`) at {}.",
                    resolved.display()
                )),
            };
        }
    };

    if bytes.len() < 8 {
        return DoctorCheck {
            name: label,
            status: CheckStatus::Fail,
            detail: format!(
                "failed to read 8-byte WASM header from {} (file too short: {} bytes)",
                resolved.display(),
                bytes.len()
            ),
            fix: Some(format!(
                "Rebuild {} as a valid WebAssembly component (`cargo build --target {DEFAULT_WASM_BUILD_TARGET}`).",
                resolved.display()
            )),
        };
    }

    if bytes[..4] != WASM_MAGIC_HEADER {
        return DoctorCheck {
            name: label,
            status: CheckStatus::Fail,
            detail: format!(
                "{} has invalid WASM magic header (got {:02x?}, expected \\0asm)",
                resolved.display(),
                &bytes[..4]
            ),
            fix: Some(format!(
                "Rebuild {} as a valid WebAssembly component (`cargo build --target {DEFAULT_WASM_BUILD_TARGET}`).",
                resolved.display()
            )),
        };
    }

    #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
    if let Some(loader) = wasm_loader
        && let Err(err) = loader.compile_bytes(&expected_plugin_name, &bytes)
    {
        return DoctorCheck {
            name: label,
            status: CheckStatus::Fail,
            detail: format!(
                "Wasmtime component validation failed for {}: {err}",
                resolved.display()
            ),
            fix: Some(format!(
                "Rebuild {} as a valid WebAssembly Component (`cargo build --target {DEFAULT_WASM_BUILD_TARGET}`).",
                resolved.display()
            )),
        };
    }

    let digest = cordis_core::integrity::blake3_hash(&bytes);
    let sig_path = cordis_package_wasm::WasmSignatureEnvelope::sidecar_path_for(resolved);
    if !sig_path.is_file() {
        if allow_unsigned_wasm {
            return DoctorCheck {
                name: label,
                status: CheckStatus::Warn,
                detail: format!(
                    "{} has valid \\0asm header (blake3={}) but is unsigned (missing {}; permitted by --allow-unsigned-wasm)",
                    resolved.display(),
                    digest.to_hex(),
                    sig_path.display()
                ),
                fix: Some(format!(
                    "Sign with `cordis sign-wasm {} --key <secret-key.sk> --plugin-name {expected_plugin_name}` before production deployment.",
                    resolved.display()
                )),
            };
        }
        return DoctorCheck {
            name: label,
            status: CheckStatus::Fail,
            detail: format!(
                "{} has valid \\0asm header (blake3={}) but is missing detached ML-DSA-65 signature {}",
                resolved.display(),
                digest.to_hex(),
                sig_path.display()
            ),
            fix: Some(format!(
                "Sign with `cordis sign-wasm {} --key <secret-key.sk> --plugin-name {expected_plugin_name}` or pass `--allow-unsigned-wasm` for local dev.",
                resolved.display()
            )),
        };
    }

    let sig_bytes = match std::fs::read(&sig_path) {
        Ok(b) => b,
        Err(err) => {
            return DoctorCheck {
                name: label,
                status: CheckStatus::Fail,
                detail: format!(
                    "cannot read signature sidecar {}: {err}",
                    sig_path.display()
                ),
                fix: Some(format!(
                    "Check read permissions on {} or re-sign with `cordis sign-wasm {} --key <secret-key.sk> --plugin-name {expected_plugin_name}`.",
                    sig_path.display(),
                    resolved.display()
                )),
            };
        }
    };

    let envelope = match cordis_package_wasm::WasmSignatureEnvelope::from_postcard(&sig_bytes) {
        Ok(env) => env,
        Err(err) => {
            return DoctorCheck {
                name: label,
                status: CheckStatus::Fail,
                detail: format!(
                    "invalid ML-DSA-65 signature sidecar {}: {err}",
                    sig_path.display()
                ),
                fix: Some(format!(
                    "Re-sign {} with `cordis sign-wasm {} --key <secret-key.sk> --plugin-name {expected_plugin_name}`.",
                    resolved.display(),
                    resolved.display()
                )),
            };
        }
    };

    if trust_store.is_empty() {
        let status = if allow_unsigned_wasm {
            CheckStatus::Warn
        } else {
            CheckStatus::Fail
        };
        return DoctorCheck {
            name: label,
            status,
            detail: format!(
                "{} has signature sidecar {} (key_id={}, blake3={}) but no trusted ML-DSA-65 public keys were configured",
                resolved.display(),
                sig_path.display(),
                envelope.key_id.to_hex(),
                digest.to_hex()
            ),
            fix: Some(
                "Pass `--trust-key <public-key.pk>` to verify the ML-DSA-65 signature against a trusted key."
                    .to_string(),
            ),
        };
    }

    match trust_store.verify_envelope_with_digest(
        digest,
        &envelope,
        Some(expected_plugin_name.as_str()),
    ) {
        Ok(verified) => DoctorCheck {
            name: label,
            status: CheckStatus::Pass,
            detail: format!(
                "{} verified (\\0asm, blake3={}, ML-DSA-65 key_id={})",
                resolved.display(),
                verified.digest.to_hex(),
                verified.signer_key_id.unwrap_or(envelope.key_id).to_hex()
            ),
            fix: None,
        },
        Err(err @ cordis_package_wasm::WasmHostError::PluginNameMismatch { .. }) => DoctorCheck {
            name: label,
            status: CheckStatus::Fail,
            detail: format!(
                "ML-DSA-65 signature verification failed for {}: {err}",
                resolved.display()
            ),
            fix: Some(format!(
                "Re-sign {} for plugin \"{expected_plugin_name}\" with `cordis sign-wasm {} --key <secret-key.sk> --plugin-name {expected_plugin_name}`.",
                resolved.display(),
                resolved.display()
            )),
        },
        Err(err) => DoctorCheck {
            name: label,
            status: CheckStatus::Fail,
            detail: format!(
                "ML-DSA-65 signature verification failed for {}: {err}",
                resolved.display()
            ),
            fix: Some(format!(
                "Ensure {} was not modified and is signed by a trusted key (`cordis sign-wasm {} --key <secret-key.sk> --plugin-name {expected_plugin_name}`).",
                resolved.display(),
                resolved.display()
            )),
        },
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn verify_ledger_file(
    path: &std::path::Path,
    allow_unsigned_ledger: bool,
    trust_store: &cordis_package_wasm::WasmTrustStore,
) -> DoctorCheck {
    let label = format!("Integrity ledger ({})", path.display());
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(err) => {
            return DoctorCheck {
                name: label,
                status: CheckStatus::Fail,
                detail: format!("cannot read ledger {}: {err}", path.display()),
                fix: Some(format!(
                    "Verify the ledger path {} exists and is readable.",
                    path.display()
                )),
            };
        }
    };
    let ledger = match cordis_core::integrity::IntegrityLedger::from_postcard_verified(&bytes) {
        Ok(ledger) => ledger,
        Err(err) => {
            return DoctorCheck {
                name: label,
                status: CheckStatus::Fail,
                detail: format!(
                    "integrity ledger verification failed for {}: {err}",
                    path.display()
                ),
                fix: Some(
                    "The BLAKE3 hash chain is corrupted or tampered; investigate before trusting runtime state."
                        .to_string(),
                ),
            };
        }
    };

    let sig_path = cordis_core::integrity::LedgerCheckpoint::sidecar_path_for(path);
    if !sig_path.is_file() {
        if allow_unsigned_ledger {
            return DoctorCheck {
                name: label,
                status: CheckStatus::Warn,
                detail: format!(
                    "{} hash chain verified ({} entry(ies), head={}) but is unsigned (missing {}; permitted by --allow-unsigned-ledger)",
                    path.display(),
                    ledger.len(),
                    ledger.head().to_hex(),
                    sig_path.display()
                ),
                fix: Some(format!(
                    "Sign with `cordis sign-ledger {} --key <secret-key.sk>` and supply `--trust-key <public-key.pk>` before production use.",
                    path.display()
                )),
            };
        }
        if trust_store.is_empty() {
            return DoctorCheck {
                name: label,
                status: CheckStatus::Warn,
                detail: format!(
                    "{} hash chain verified ({} entry(ies), head={}) but is unsigned (missing {} and no --trust-key configured)",
                    path.display(),
                    ledger.len(),
                    ledger.head().to_hex(),
                    sig_path.display()
                ),
                fix: Some(format!(
                    "Sign with `cordis sign-ledger {} --key <secret-key.sk>` and verify with `--trust-key <public-key.pk>`.",
                    path.display()
                )),
            };
        }
        return DoctorCheck {
            name: label,
            status: CheckStatus::Fail,
            detail: format!(
                "{} hash chain verified ({} entry(ies), head={}) but is missing detached ML-DSA-65 checkpoint signature {}",
                path.display(),
                ledger.len(),
                ledger.head().to_hex(),
                sig_path.display()
            ),
            fix: Some(format!(
                "Sign with `cordis sign-ledger {} --key <secret-key.sk>` or pass `--allow-unsigned-ledger` for local dev.",
                path.display()
            )),
        };
    }

    let sig_bytes = match std::fs::read(&sig_path) {
        Ok(b) => b,
        Err(err) => {
            return DoctorCheck {
                name: label,
                status: CheckStatus::Fail,
                detail: format!(
                    "cannot read ledger checkpoint sidecar {}: {err}",
                    sig_path.display()
                ),
                fix: Some(format!(
                    "Check read permissions on {} or re-sign with `cordis sign-ledger {} --key <secret-key.sk>`.",
                    sig_path.display(),
                    path.display()
                )),
            };
        }
    };

    let checkpoint = match cordis_core::integrity::LedgerCheckpoint::from_postcard(&sig_bytes) {
        Ok(cp) => cp,
        Err(err) => {
            return DoctorCheck {
                name: label,
                status: CheckStatus::Fail,
                detail: format!(
                    "invalid ML-DSA-65 ledger checkpoint sidecar {}: {err}",
                    sig_path.display()
                ),
                fix: Some(format!(
                    "Re-sign {} with `cordis sign-ledger {} --key <secret-key.sk>`.",
                    path.display(),
                    path.display()
                )),
            };
        }
    };

    let Some(public_key) = trust_store.get(&checkpoint.key_id) else {
        let detail = if trust_store.is_empty() {
            format!(
                "{} has checkpoint signature {} (key_id={}) but no trusted ML-DSA-65 public keys were configured",
                path.display(),
                sig_path.display(),
                checkpoint.key_id.to_hex()
            )
        } else {
            format!(
                "{} checkpoint signature {} was signed by untrusted ML-DSA-65 key_id={}",
                path.display(),
                sig_path.display(),
                checkpoint.key_id.to_hex()
            )
        };
        return DoctorCheck {
            name: label,
            status: CheckStatus::Fail,
            detail,
            fix: Some(
                "Pass `--trust-key <public-key.pk>` matching the ledger checkpoint signer key, or re-sign with a trusted key."
                    .to_string(),
            ),
        };
    };

    match ledger.verify_checkpoint(&checkpoint, public_key) {
        Ok(()) => DoctorCheck {
            name: label,
            status: CheckStatus::Pass,
            detail: format!(
                "{} hash chain and ML-DSA-65 checkpoint verified ({} entry(ies), head={}, key_id={})",
                path.display(),
                ledger.len(),
                ledger.head().to_hex(),
                checkpoint.key_id.to_hex()
            ),
            fix: None,
        },
        Err(err) => DoctorCheck {
            name: label,
            status: CheckStatus::Fail,
            detail: format!(
                "ML-DSA-65 ledger checkpoint verification failed for {}: {err}",
                path.display()
            ),
            fix: Some(format!(
                "The ledger may have been forged or modified after signing; investigate before re-signing with `cordis sign-ledger {} --key <secret-key.sk>`.",
                path.display()
            )),
        },
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn verify_ipc_temp_dir(temp_dir: &std::path::Path) -> DoctorCheck {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hash, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);

    let mut hasher = RandomState::new().build_hasher();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    nanos.hash(&mut hasher);
    std::process::id().hash(&mut hasher);
    PROBE_SEQ.fetch_add(1, Ordering::Relaxed).hash(&mut hasher);
    let probe_name = format!(".cordis-doctor-probe-{:016x}", hasher.finish());
    let probe_path = temp_dir.join(probe_name);

    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe_path)
    {
        Ok(_file) => {
            let _ = std::fs::remove_file(&probe_path);
            DoctorCheck {
                name: "IPC temp directory".to_string(),
                status: CheckStatus::Pass,
                detail: format!(
                    "{} is writable for supervisor IPC sockets",
                    temp_dir.display()
                ),
                fix: None,
            }
        }
        Err(err) => DoctorCheck {
            name: "IPC temp directory".to_string(),
            status: CheckStatus::Fail,
            detail: format!("cannot write to {}: {err}", temp_dir.display()),
            fix: Some(format!(
                "Grant write permissions to {} or set `TMPDIR` to a writable directory.",
                temp_dir.display()
            )),
        },
    }
}

/// Formats a [`DoctorReport`] with `[PASS]` / `[WARN]` / `[FAIL]` lines and actionable fixes.
pub fn format_doctor_report(report: &DoctorReport) -> String {
    let mut lines = Vec::new();
    lines.push("Cordis Doctor".to_string());
    lines.push("-------------".to_string());
    for check in &report.checks {
        lines.push(format!(
            "[{}] {}: {}",
            check.status.label(),
            check.name,
            check.detail
        ));
        if let Some(ref fix) = check.fix {
            lines.push(format!("       Fix: {fix}"));
        }
    }
    let (pass, warn, fail) = report.counts();
    lines.push(format!(
        "Summary: {pass} passed, {warn} warning(s), {fail} failed"
    ));
    lines.join("\n")
}
