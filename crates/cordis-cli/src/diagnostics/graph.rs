use std::collections::HashSet;

use cordis_core::{Component, Context, DependencyGraphSnapshot, EffectOutput};
#[cfg(not(target_arch = "wasm32"))]
use cordis_include::parse_yaml;
#[cfg(not(target_arch = "wasm32"))]
use cordis_spec::{ConfigValue, GROUP_NAME};

use super::check::push_unique_plugin;
#[cfg(not(target_arch = "wasm32"))]
use super::check::{collect_plugin_paths, looks_like_plugin_file_path, resolve_plugin_disk_path};
use super::service_validation::strip_plugin_instance_suffix;
use crate::cli::GraphFormat;
use crate::config::EnvLoadOptions;

// ---------------------------------------------------------------------------
// Dependency graph export (`--graph`)
// ---------------------------------------------------------------------------

/// Rendered dependency graph output produced by `--graph`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphOutput {
    /// UTF-8 text output (`dot`, `mermaid`, `json`).
    Text(String),
    /// Binary `postcard` output (`postcard`).
    Binary(Vec<u8>),
}

/// Formats a [`DependencyGraphSnapshot`] according to the requested [`GraphFormat`].
///
/// - `dot` and `mermaid` delegate to `cordis-core`'s pure zero-regex formatters.
/// - `json` serializes using `sonic-rs` (on non-wasm32 targets).
/// - `postcard` encodes using [`cordis_core::encode_postcard`].
pub fn format_dependency_graph(
    snapshot: &DependencyGraphSnapshot,
    format: GraphFormat,
) -> Result<GraphOutput, String> {
    match format {
        GraphFormat::Dot => Ok(GraphOutput::Text(snapshot.to_dot())),
        GraphFormat::Mermaid => Ok(GraphOutput::Text(snapshot.to_mermaid())),
        GraphFormat::Json => {
            #[cfg(not(target_arch = "wasm32"))]
            {
                sonic_rs::to_string(snapshot)
                    .map(GraphOutput::Text)
                    .map_err(|err| format!("failed to serialize dependency graph as JSON: {err}"))
            }
            #[cfg(target_arch = "wasm32")]
            {
                Err(
                    "JSON dependency graph serialization is unavailable on wasm32 targets"
                        .to_string(),
                )
            }
        }
        GraphFormat::Postcard => cordis_core::encode_postcard(snapshot)
            .map(GraphOutput::Binary)
            .map_err(|err| format!("failed to encode dependency graph as postcard: {err}")),
    }
}

fn builtin_plugin_wiring(specifier: &str) -> (&'static [&'static str], &'static [&'static str]) {
    match strip_plugin_instance_suffix(specifier) {
        "@cordisjs/server" => (&["server", "std:wasm-http-bridge"], &[]),
        "@cordisjs/http" => (&["http"], &[]),
        "@cordisjs/timer" => (&["timer"], &[]),
        "@cordisjs/ssr" => (&["ssr", "std:ssr-bridge"], &["server"]),
        "@cordisjs/template" => (&["std:template"], &[]),
        "@cordisjs/hmr" => (&["hmr"], &[]),
        "@cordisjs/package-manager" => (&["package-manager"], &[]),
        "@cordisjs/logger" => (&["logger"], &[]),
        "@cordisjs/env" => (&["env"], &[]),
        _ => (&[], &[]),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn collect_configured_plugin_names(
    value: &ConfigValue,
    seen: &mut HashSet<String>,
    out: &mut Vec<String>,
) {
    match value {
        ConfigValue::RawValue(inner) => collect_configured_plugin_names(inner, seen, out),
        ConfigValue::Array(items) => {
            for item in items {
                match item {
                    ConfigValue::String(s) if !s.trim().is_empty() => {
                        push_unique_plugin(s.trim(), seen, out);
                    }
                    ConfigValue::Object(_) | ConfigValue::RawValue(_) => {
                        collect_configured_plugin_names(item, seen, out);
                    }
                    _ => {}
                }
            }
        }
        ConfigValue::Object(entries) => {
            if value.spec_name() == Some(GROUP_NAME) {
                if let Some(cfg) = value.get("config") {
                    collect_configured_plugin_names(cfg, seen, out);
                }
                return;
            }
            for (key, val) in entries {
                match key.as_str() {
                    "plugins" => match val {
                        ConfigValue::Object(plugin_map) => {
                            for (plugin_key, plugin_val) in plugin_map {
                                if !plugin_key.trim().is_empty() {
                                    push_unique_plugin(plugin_key.trim(), seen, out);
                                }
                                collect_configured_plugin_names(plugin_val, seen, out);
                            }
                        }
                        ConfigValue::Array(_) | ConfigValue::RawValue(_) => {
                            collect_configured_plugin_names(val, seen, out);
                        }
                        ConfigValue::String(s) if !s.trim().is_empty() => {
                            push_unique_plugin(s.trim(), seen, out);
                        }
                        _ => {}
                    },
                    "wasm_plugins" | "wasmPlugins" => {
                        collect_plugin_paths(val, true, seen, out);
                    }
                    "name" => {
                        if let Some(s) = val.as_str() {
                            let trimmed = s.trim();
                            if !trimmed.is_empty() && trimmed != GROUP_NAME {
                                push_unique_plugin(trimmed, seen, out);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

/// Builds a read-only static [`DependencyGraphSnapshot`] for a Cordis configuration
/// file and any extra `--wasm` plugins without starting network services or executing
/// WASM code.
pub fn build_dependency_graph_for_config(
    config_path: &str,
    env: &EnvLoadOptions,
    extra_plugins: &[String],
    require_config: bool,
) -> Result<DependencyGraphSnapshot, String> {
    let ctx = Context::new();
    let mut seen = HashSet::new();
    let mut plugins = Vec::new();

    #[cfg(not(target_arch = "wasm32"))]
    let base_dir: Option<&std::path::Path> = {
        let path = std::path::Path::new(config_path);
        match std::fs::read_to_string(path) {
            Ok(content) => {
                let doc = parse_yaml(&content);
                if let Some(err) = doc.errors.first() {
                    return Err(format!(
                        "failed to parse config {config_path}: {}",
                        err.message
                    ));
                }
                collect_configured_plugin_names(&doc.value, &mut seen, &mut plugins);
            }
            Err(err) if !require_config && err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!("failed to read config file {config_path}: {err}"));
            }
        }
        let _ = env;
        path.parent().filter(|p| !p.as_os_str().is_empty())
    };

    #[cfg(target_arch = "wasm32")]
    {
        let _ = (config_path, env);
        if require_config {
            return Err("filesystem checks are unavailable on wasm32 targets".to_string());
        }
    }

    for extra in extra_plugins {
        if !extra.trim().is_empty() {
            push_unique_plugin(extra.trim(), &mut seen, &mut plugins);
        }
    }

    for specifier in plugins {
        let (builtin_provides, builtin_injects) = builtin_plugin_wiring(&specifier);
        let provides: Vec<String> = builtin_provides.iter().map(|s| (*s).to_string()).collect();

        #[cfg(not(target_arch = "wasm32"))]
        let (display_name, injects) = {
            let mut display_name = specifier.clone();
            let mut injects: Vec<String> =
                builtin_injects.iter().map(|s| (*s).to_string()).collect();
            if looks_like_plugin_file_path(&specifier) {
                let resolved = resolve_plugin_disk_path(&specifier, base_dir);
                if let Some(manifest_path) = crate::config::find_wasm_sidecar_manifest(&resolved)
                    && let Ok(manifest) = crate::config::load_wasm_manifest_file(&manifest_path)
                {
                    if !manifest.name.trim().is_empty() {
                        display_name = manifest.name;
                    }
                    for dep in manifest.inject {
                        if !injects.contains(&dep) {
                            injects.push(dep);
                        }
                    }
                }
            }
            (display_name, injects)
        };

        #[cfg(target_arch = "wasm32")]
        let (display_name, injects) = (
            specifier.clone(),
            builtin_injects
                .iter()
                .map(|s| (*s).to_string())
                .collect::<Vec<String>>(),
        );

        let mut comp = Component::new(|_ctx| Ok(EffectOutput::None)).with_name(display_name);
        if !provides.is_empty() {
            comp = comp.with_provide(provides);
        }
        if !injects.is_empty() {
            comp = comp.with_inject(injects);
        }
        let _ = ctx.use_component(comp);
    }

    Ok(ctx.dependency_graph())
}
