use std::collections::HashSet;
use std::fmt;

use cordis_core::{Component, Context, DependencyGraphSnapshot, EffectOutput, FiberState};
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

fn fiber_state_label(state: FiberState) -> &'static str {
    match state {
        FiberState::Pending => "Pending",
        FiberState::Loading => "Loading",
        FiberState::Active => "Active",
        FiberState::Failed => "Failed",
        FiberState::Disposed => "Disposed",
        FiberState::Unloading => "Unloading",
        FiberState::Updating => "Updating",
    }
}

/// Linear-time ASCII character escaping for Graphviz DOT double-quoted labels.
///
/// Escapes quotes, brackets, backslashes, and control whitespace without regex
/// or temporary string allocations.
fn write_dot_escaped(out: &mut impl fmt::Write, s: &str) -> fmt::Result {
    let mut start = 0;
    for (idx, ch) in s.char_indices() {
        let replacement = match ch {
            '\\' => "\\\\",
            '"' => "\\\"",
            '[' => "\\[",
            ']' => "\\]",
            '\n' => "\\n",
            '\r' => "\\r",
            '\t' => "\\t",
            _ => continue,
        };
        if start < idx {
            out.write_str(&s[start..idx])?;
        }
        out.write_str(replacement)?;
        start = idx + ch.len_utf8();
    }
    if start < s.len() {
        out.write_str(&s[start..])?;
    }
    Ok(())
}

/// Linear-time ASCII character escaping for Mermaid node and edge labels.
///
/// Escapes quotes, brackets, braces, parentheses, angle brackets, pipes, backslashes,
/// and newlines without regex or temporary string allocations.
fn write_mermaid_escaped(out: &mut impl fmt::Write, s: &str) -> fmt::Result {
    let mut start = 0;
    for (idx, ch) in s.char_indices() {
        let replacement = match ch {
            '"' => "&quot;",
            '[' => "&#91;",
            ']' => "&#93;",
            '(' => "&#40;",
            ')' => "&#41;",
            '{' => "&#123;",
            '}' => "&#125;",
            '<' => "&lt;",
            '>' => "&gt;",
            '|' => "&#124;",
            '\\' => "&#92;",
            '\n' => "<br/>",
            '\r' => "",
            '\t' => " ",
            _ => continue,
        };
        if start < idx {
            out.write_str(&s[start..idx])?;
        }
        out.write_str(replacement)?;
        start = idx + ch.len_utf8();
    }
    if start < s.len() {
        out.write_str(&s[start..])?;
    }
    Ok(())
}

/// Writes a [`DependencyGraphSnapshot`] in Graphviz DOT format directly into `out`.
pub fn write_dot(snapshot: &DependencyGraphSnapshot, out: &mut impl fmt::Write) -> fmt::Result {
    out.write_str("digraph cordis_dependencies {\n  rankdir=LR;\n  node [shape=box];\n")?;
    for node in &snapshot.nodes {
        write!(out, "  f{} [label=\"", node.fiber_id)?;
        write_dot_escaped(out, &node.name)?;
        writeln!(out, " ({})\"];", fiber_state_label(node.state))?;
    }
    for (idx, edge) in snapshot.edges.iter().enumerate() {
        if let Some(target) = edge.to_fiber_id {
            write!(out, "  f{} -> f{} [label=\"", edge.from_fiber_id, target)?;
            write_dot_escaped(out, &edge.service)?;
            writeln!(out, " (r{})\"];", edge.realm_id.raw())?;
        } else {
            write!(out, "  missing_{idx} [label=\"")?;
            write_dot_escaped(out, &edge.service)?;
            writeln!(
                out,
                " (r{})\", style=dashed, shape=ellipse];",
                edge.realm_id.raw()
            )?;
            write!(out, "  f{} -> missing_{idx} [label=\"", edge.from_fiber_id)?;
            write_dot_escaped(out, &edge.service)?;
            writeln!(out, " (r{})\", style=dashed];", edge.realm_id.raw())?;
        }
    }
    out.write_str("}\n")
}

/// Writes a [`DependencyGraphSnapshot`] in Mermaid flowchart format directly into `out`.
pub fn write_mermaid(snapshot: &DependencyGraphSnapshot, out: &mut impl fmt::Write) -> fmt::Result {
    out.write_str("graph LR\n")?;
    for node in &snapshot.nodes {
        write!(out, "  f{}[\"", node.fiber_id)?;
        write_mermaid_escaped(out, &node.name)?;
        writeln!(out, " ({})\"]", fiber_state_label(node.state))?;
    }
    for (idx, edge) in snapshot.edges.iter().enumerate() {
        if let Some(target) = edge.to_fiber_id {
            write!(out, "  f{} -->|\"", edge.from_fiber_id)?;
            write_mermaid_escaped(out, &edge.service)?;
            writeln!(out, " (r{})\"| f{}", edge.realm_id.raw(), target)?;
        } else {
            write!(out, "  missing_{idx}([\"")?;
            write_mermaid_escaped(out, &edge.service)?;
            writeln!(out, " (r{})\"])", edge.realm_id.raw())?;
            write!(out, "  f{} -.->|\"", edge.from_fiber_id)?;
            write_mermaid_escaped(out, &edge.service)?;
            writeln!(out, " (r{})\"| missing_{idx}", edge.realm_id.raw())?;
        }
    }
    Ok(())
}

/// Renders a [`DependencyGraphSnapshot`] as a Graphviz DOT string.
pub fn to_dot(snapshot: &DependencyGraphSnapshot) -> String {
    let cap = 64 + snapshot.nodes.len() * 48 + snapshot.edges.len() * 72;
    let mut out = String::with_capacity(cap);
    let _ = write_dot(snapshot, &mut out);
    out
}

/// Renders a [`DependencyGraphSnapshot`] as a Mermaid flowchart string.
pub fn to_mermaid(snapshot: &DependencyGraphSnapshot) -> String {
    let cap = 16 + snapshot.nodes.len() * 40 + snapshot.edges.len() * 64;
    let mut out = String::with_capacity(cap);
    let _ = write_mermaid(snapshot, &mut out);
    out
}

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
/// - `dot` and `mermaid` render directly via pure zero-regex formatters.
/// - `json` serializes using `sonic-rs` (on non-wasm32 targets).
/// - `postcard` encodes using [`cordis_core::encode_postcard`].
pub fn format_dependency_graph(
    snapshot: &DependencyGraphSnapshot,
    format: GraphFormat,
) -> Result<GraphOutput, String> {
    match format {
        GraphFormat::Dot => Ok(GraphOutput::Text(to_dot(snapshot))),
        GraphFormat::Mermaid => Ok(GraphOutput::Text(to_mermaid(snapshot))),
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
