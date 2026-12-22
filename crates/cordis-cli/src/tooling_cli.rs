//! Polyglot plugin developer tooling commands:
//! - `cordis wit [--version <0.2.0|0.1.0>] [--out <path>]`: exports the embedded `cordis:plugin`
//!   WIT contract (`0.2.0` by default, or `0.1.0`).
//! - `cordis manifest compile|inspect|validate`: converts JSON manifests (parsed with `sonic-rs`)
//!   into validated binary `.postcard` sidecars (`WasmPluginManifest`) and inspects/validates them.

/// Default WIT contract version exported by `cordis wit` and `cordis wit export`.
pub const DEFAULT_WIT_VERSION: &str = "0.2.0";

/// Supported WIT contract versions accepted by `cordis wit --version`.
pub const SUPPORTED_WIT_VERSIONS: &[&str] = &["0.2.0", "0.1.0"];

/// Exact contents of `crates/cordis-package-wasm/wit/v0_2_0/cordis-plugin.wit` embedded read-only at compile time.
pub const CORDIS_PLUGIN_WIT_V0_2_0: &str =
    include_str!("../../cordis-package-wasm/wit/v0_2_0/cordis-plugin.wit");

/// Exact contents of `crates/cordis-package-wasm/wit/cordis-plugin.wit` (`0.1.0`) embedded read-only at compile time.
pub const CORDIS_PLUGIN_WIT_V0_1_0: &str =
    include_str!("../../cordis-package-wasm/wit/cordis-plugin.wit");

/// Default embedded WIT contract (`cordis:plugin@0.2.0`).
pub const CORDIS_PLUGIN_WIT: &str = CORDIS_PLUGIN_WIT_V0_2_0;

/// Resolves a requested WIT contract version (`"0.2.0"` or `"0.1.0"`) to its canonical version
/// string and embedded WIT source.
pub fn resolve_wit_contract(version: &str) -> Result<(&'static str, &'static str), String> {
    match version.trim() {
        "0.2.0" => Ok(("0.2.0", CORDIS_PLUGIN_WIT_V0_2_0)),
        "0.1.0" => Ok(("0.1.0", CORDIS_PLUGIN_WIT_V0_1_0)),
        other => Err(format!(
            "unsupported WIT contract version \"{other}\" (valid versions: {})",
            SUPPORTED_WIT_VERSIONS.join(", ")
        )),
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::path::{Path, PathBuf};

    use cordis_package_wasm::{WasmPluginManifest, encode_postcard};
    use serde::Serialize;

    use super::resolve_wit_contract;
    use crate::cli::{
        ManifestCompileOptions, ManifestInspectOptions, ManifestValidateOptions, SchemaOptions,
        WitOptions,
    };
    use crate::config::{WASM_MANIFEST_SIDECAR_EXT, load_wasm_manifest_file};
    use crate::diagnostics::export_config_json_schema;

    /// Result returned by [`run_wit`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct WitExportOutput {
        pub version: String,
        pub content: &'static str,
        pub out_path: Option<PathBuf>,
        pub bytes_written: usize,
    }

    /// Result returned by [`run_schema`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SchemaExportOutput {
        pub schema: String,
        pub out_path: Option<PathBuf>,
        pub bytes_written: usize,
    }

    /// Result returned by [`run_manifest_compile`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ManifestCompileOutput {
        pub input_path: PathBuf,
        pub output_path: PathBuf,
        pub plugin_name: String,
        pub bytes_written: usize,
    }

    /// Result returned by [`run_manifest_inspect`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ManifestInspectOutput {
        pub path: PathBuf,
        pub manifest: WasmPluginManifest,
    }

    /// Result returned by [`run_manifest_validate`].
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct ManifestValidateOutput {
        pub path: String,
        pub valid: bool,
        pub name: String,
        pub inject_count: usize,
        pub allowed_events_count: usize,
        pub allowed_outbound_hosts_count: usize,
    }

    /// Exports the embedded `cordis-plugin.wit` contract either to `options.out_path` or stdout.
    pub fn run_wit(options: &WitOptions) -> Result<WitExportOutput, String> {
        let (version, content) = resolve_wit_contract(&options.version)?;
        match options.out_path.as_deref() {
            Some(raw_out) => {
                let out_path = PathBuf::from(raw_out);
                if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    std::fs::create_dir_all(parent).map_err(|err| {
                        format!(
                            "failed to create output directory {}: {err}",
                            parent.display()
                        )
                    })?;
                }
                std::fs::write(&out_path, content).map_err(|err| {
                    format!(
                        "failed to write WIT contract to {}: {err}",
                        out_path.display()
                    )
                })?;
                Ok(WitExportOutput {
                    version: version.to_string(),
                    content,
                    out_path: Some(out_path),
                    bytes_written: content.len(),
                })
            }
            None => Ok(WitExportOutput {
                version: version.to_string(),
                content,
                out_path: None,
                bytes_written: content.len(),
            }),
        }
    }

    /// Exports Draft 2020-12 JSON Schema for `cordis.yml` (or a specific built-in service)
    /// either to `options.out_path` or for stdout output.
    pub fn run_schema(options: &SchemaOptions) -> Result<SchemaExportOutput, String> {
        let schema = export_config_json_schema(options.service.as_deref())?;
        match options.out_path.as_deref() {
            Some(raw_out) => {
                let trimmed = raw_out.trim();
                if trimmed.is_empty() {
                    return Err("--out requires a non-empty file path".to_string());
                }
                let out_path = PathBuf::from(trimmed);
                if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    std::fs::create_dir_all(parent).map_err(|err| {
                        format!(
                            "failed to create output directory {}: {err}",
                            parent.display()
                        )
                    })?;
                }
                let bytes_written = schema.len();
                std::fs::write(&out_path, &schema).map_err(|err| {
                    format!(
                        "failed to write JSON Schema to {}: {err}",
                        out_path.display()
                    )
                })?;
                Ok(SchemaExportOutput {
                    schema,
                    out_path: Some(out_path),
                    bytes_written,
                })
            }
            None => {
                let bytes_written = schema.len();
                Ok(SchemaExportOutput {
                    schema,
                    out_path: None,
                    bytes_written,
                })
            }
        }
    }

    /// Resolves the default `.postcard` output path for `cordis manifest compile <input>`.
    pub fn default_manifest_output_path(input_path: &Path) -> PathBuf {
        let is_json = input_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        if is_json {
            input_path.with_extension(WASM_MANIFEST_SIDECAR_EXT)
        } else {
            let mut appended = input_path.as_os_str().to_os_string();
            appended.push(".");
            appended.push(WASM_MANIFEST_SIDECAR_EXT);
            PathBuf::from(appended)
        }
    }

    /// Reads a JSON manifest via `sonic-rs`, validates it as [`WasmPluginManifest`], and writes
    /// a binary `postcard` sidecar to disk.
    pub fn run_manifest_compile(
        options: &ManifestCompileOptions,
    ) -> Result<ManifestCompileOutput, String> {
        let input_path = PathBuf::from(&options.input_path);
        let raw = std::fs::read(&input_path).map_err(|err| {
            format!(
                "failed to read manifest input {}: {err}",
                input_path.display()
            )
        })?;
        let manifest: WasmPluginManifest = sonic_rs::from_slice(&raw).map_err(|err| {
            format!(
                "failed to parse JSON manifest {}: {err}",
                input_path.display()
            )
        })?;
        manifest
            .validate()
            .map_err(|err| format!("invalid manifest {}: {err}", input_path.display()))?;

        let encoded = encode_postcard(&manifest).map_err(|err| {
            format!(
                "failed to encode postcard manifest {}: {err}",
                input_path.display()
            )
        })?;

        let output_path = match options.out_path.as_deref() {
            Some(out) => PathBuf::from(out),
            None => default_manifest_output_path(&input_path),
        };
        if let Some(parent) = output_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|err| {
                format!(
                    "failed to create output directory {}: {err}",
                    parent.display()
                )
            })?;
        }
        std::fs::write(&output_path, &encoded).map_err(|err| {
            format!(
                "failed to write postcard manifest {}: {err}",
                output_path.display()
            )
        })?;

        Ok(ManifestCompileOutput {
            input_path,
            output_path,
            plugin_name: manifest.name,
            bytes_written: encoded.len(),
        })
    }

    /// Loads and validates an existing `.postcard` (or explicit `.json`) plugin manifest for inspection.
    pub fn run_manifest_inspect(
        options: &ManifestInspectOptions,
    ) -> Result<ManifestInspectOutput, String> {
        let path = PathBuf::from(&options.path);
        let manifest = load_wasm_manifest_file(&path)?;
        Ok(ManifestInspectOutput { path, manifest })
    }

    /// Loads and validates an existing `.postcard` (or explicit `.json`) plugin manifest.
    pub fn run_manifest_validate(
        options: &ManifestValidateOptions,
    ) -> Result<ManifestValidateOutput, String> {
        let path = PathBuf::from(&options.path);
        let manifest = load_wasm_manifest_file(&path)?;
        Ok(ManifestValidateOutput {
            path: path.display().to_string(),
            valid: true,
            name: manifest.name,
            inject_count: manifest.inject.len(),
            allowed_events_count: manifest.allowed_events.len(),
            allowed_outbound_hosts_count: manifest.allowed_outbound_hosts.len(),
        })
    }

    /// Formats [`ManifestCompileOutput`] for human-readable CLI output.
    pub fn format_manifest_compile_output(out: &ManifestCompileOutput) -> String {
        let label = if out.plugin_name.is_empty() {
            "<unnamed>"
        } else {
            out.plugin_name.as_str()
        };
        format!(
            "Compiled manifest ({label}): {} -> {} ({} bytes)",
            out.input_path.display(),
            out.output_path.display(),
            out.bytes_written
        )
    }

    /// Formats [`ManifestInspectOutput`] as pretty JSON (via `sonic-rs`) or deterministic human text.
    pub fn format_manifest_inspect_output(
        out: &ManifestInspectOutput,
        json: bool,
    ) -> Result<String, String> {
        if json {
            return sonic_rs::to_string_pretty(&out.manifest)
                .map_err(|err| format!("failed to serialize manifest as JSON: {err}"));
        }

        let m = &out.manifest;
        let mut lines = Vec::new();
        lines.push(format!("Manifest: {}", out.path.display()));
        lines.push(format!(
            "  name: {}",
            if m.name.is_empty() {
                "<unnamed>"
            } else {
                m.name.as_str()
            }
        ));
        lines.push(format!("  inject: {}", format_sorted_set(&m.inject)));
        lines.push(format!(
            "  allowed_events: {}",
            format_sorted_set(&m.allowed_events)
        ));
        lines.push(format!(
            "  allowed_outbound_hosts: {}",
            format_sorted_set(&m.allowed_outbound_hosts)
        ));
        lines.push(format!(
            "  allowed_env: {}",
            format_sorted_set(&m.allowed_env)
        ));
        lines.push(format!(
            "  allowed_kv_stores: {}",
            format_sorted_set(&m.allowed_kv_stores)
        ));
        lines.push(format!(
            "  allowed_variables: {}",
            format_sorted_set(&m.allowed_variables)
        ));
        if let Some(ref fs_root) = m.fs_root {
            lines.push(format!("  fs_root: {fs_root}"));
        }
        if let Some(ref sha256) = m.expected_sha256 {
            lines.push(format!("  expected_sha256: {sha256}"));
        }
        if let Some(ref blake3) = m.expected_blake3 {
            lines.push(format!("  expected_blake3: {blake3}"));
        }
        if let Some(ref limits) = m.limits {
            lines.push(format!("  limits: {limits:?}"));
        }
        if let Some(ref schema) = m.config_schema {
            lines.push(format!(
                "  config_schema: strict={}, fields={}",
                schema.strict,
                schema.fields.len()
            ));
        }
        if let Some(ref sig) = m.signature {
            lines.push(format!(
                "  signature: algorithm={}, pk={} bytes, sig={} bytes",
                sig.algorithm,
                sig.public_key.len(),
                sig.signature.len()
            ));
        }
        Ok(lines.join("\n"))
    }

    /// Formats [`ManifestValidateOutput`] for human-readable CLI output.
    pub fn format_manifest_validate_output(out: &ManifestValidateOutput) -> String {
        let label = if out.name.is_empty() {
            "<unnamed>"
        } else {
            out.name.as_str()
        };
        format!(
            "Manifest valid ({label}): {} (inject={}, events={}, outbound_hosts={})",
            out.path, out.inject_count, out.allowed_events_count, out.allowed_outbound_hosts_count
        )
    }

    fn format_sorted_set(set: &std::collections::HashSet<String>) -> String {
        if set.is_empty() {
            return "(none)".to_string();
        }
        let mut items: Vec<&str> = set.iter().map(String::as_str).collect();
        items.sort_unstable();
        items.join(", ")
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::{
    ManifestCompileOutput, ManifestInspectOutput, ManifestValidateOutput, SchemaExportOutput,
    WitExportOutput, default_manifest_output_path, format_manifest_compile_output,
    format_manifest_inspect_output, format_manifest_validate_output, run_manifest_compile,
    run_manifest_inspect, run_manifest_validate, run_schema, run_wit,
};
