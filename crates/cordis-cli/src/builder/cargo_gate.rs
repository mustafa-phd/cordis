use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};

use super::cargo_gate_paths::{collect_workspace_member_dirs, resolve_contained_dir};

use super::types::BuildError;
use crate::config::PluginPolicyError;

/// Bounded upper limit for reading `Cargo.toml` during pre-build security validation (1 MiB).
pub(super) const MAX_CARGO_TOML_BYTES: u64 = 1024 * 1024;

/// Maximum number of local crate directories inspected per plugin source tree.
const MAX_VALIDATED_MANIFESTS: usize = 64;

/// Maximum traversal depth for nested local `path` dependencies and `[workspace].members`.
pub(super) const MAX_MANIFEST_TRAVERSAL_DEPTH: usize = 8;

/// Maximum number of filesystem entries scanned while expanding `[workspace].members` globs.
pub(super) const MAX_GLOB_SCAN_ENTRIES: usize = 1024;

/// Package metadata table keys recognized by Cargo (including the legacy `[project]` alias).
const PACKAGE_TABLE_KEYS: &[&str] = &["package", "project"];

/// Dependency table keys recognized by Cargo (including legacy underscore aliases).
const DEPENDENCY_TABLE_KEYS: &[&str] = &[
    "dependencies",
    "dev-dependencies",
    "dev_dependencies",
    "build-dependencies",
    "build_dependencies",
];

pub(super) fn rust_policy_error(
    source_dir: &Path,
    plugin_id: &str,
    reason: impl Into<String>,
) -> BuildError {
    BuildError::Policy(PluginPolicyError {
        path: format!("{plugin_id} ({})", source_dir.display()),
        reason: reason.into(),
    })
}

/// Parses `[lib].name`, `[package].name`, or legacy `[project].name` from a `Cargo.toml`
/// document using the `toml` crate.
pub(super) fn parse_cargo_lib_or_package_name(content: &str) -> Option<String> {
    let table: toml::Table = toml::from_str(content).ok()?;
    let lib_name = table
        .get("lib")
        .and_then(toml::Value::as_table)
        .and_then(|lib| lib.get("name"))
        .and_then(toml::Value::as_str)
        .filter(|name| !name.is_empty());
    if let Some(name) = lib_name {
        return Some(name.to_string());
    }
    for key in PACKAGE_TABLE_KEYS {
        if let Some(name) = table
            .get(*key)
            .and_then(toml::Value::as_table)
            .and_then(|pkg| pkg.get("name"))
            .and_then(toml::Value::as_str)
            .filter(|name| !name.is_empty())
        {
            return Some(name.to_string());
        }
    }
    None
}

/// Fail-closed, zero-regex, bounded pre-build security gate for Rust WASM plugin sources.
///
/// Parses `Cargo.toml` with the `toml` crate and rejects host-execution and build-hijacking
/// vectors across `source_dir` and any local `[workspace].members` or `path` dependencies
/// before spawning any compiler process:
/// - `.cargo/config`, `.cargo/config.toml`, or any `.cargo/config*`
/// - Malformed or non-UTF-8 `Cargo.toml`, or manifests exceeding `MAX_CARGO_TOML_BYTES`
/// - `build.rs` (unless `[package]` explicitly sets `build = false`)
/// - Explicit `package.build` (`true`, string path, or unexpected type)
/// - `lib.proc-macro = true`, `lib.proc_macro = true`, or non-boolean values
/// - Local `path` dependencies or `[workspace].members` escaping `source_dir` (including symlinks)
pub fn validate_rust_plugin_source(source_dir: &Path, plugin_id: &str) -> Result<(), BuildError> {
    let root_canon = std::fs::canonicalize(source_dir).map_err(|err| {
        rust_policy_error(
            source_dir,
            plugin_id,
            format!("failed to canonicalize Rust plugin source directory before build: {err}"),
        )
    })?;
    if !root_canon.is_dir() {
        return Err(rust_policy_error(
            source_dir,
            plugin_id,
            "Rust plugin source path is not a directory",
        ));
    }

    let mut visited_dirs: HashSet<PathBuf> = HashSet::new();
    let mut checked_cargo_config_dirs: HashSet<PathBuf> = HashSet::new();
    let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::new();
    let mut glob_scan_budget: usize = MAX_GLOB_SCAN_ENTRIES;

    visited_dirs.insert(root_canon.clone());
    queue.push_back((root_canon.clone(), 0));

    while let Some((crate_dir, depth)) = queue.pop_front() {
        check_cargo_config_chain(
            &root_canon,
            &crate_dir,
            source_dir,
            plugin_id,
            &mut checked_cargo_config_dirs,
        )?;

        let mut build_script_disabled = false;
        let cargo_toml_path = crate_dir.join("Cargo.toml");
        if std::fs::symlink_metadata(&cargo_toml_path).is_ok() {
            let manifest_canon = std::fs::canonicalize(&cargo_toml_path).map_err(|err| {
                rust_policy_error(
                    source_dir,
                    plugin_id,
                    format!(
                        "failed to resolve {} before build: {err}",
                        cargo_toml_path.display()
                    ),
                )
            })?;
            if !manifest_canon.starts_with(&root_canon) {
                return Err(rust_policy_error(
                    source_dir,
                    plugin_id,
                    format!(
                        "Cargo.toml at {} resolves outside plugin source directory",
                        cargo_toml_path.display()
                    ),
                ));
            }

            let table = read_and_parse_cargo_toml(&manifest_canon, source_dir, plugin_id)?;
            build_script_disabled = validate_manifest_policy(&table, source_dir, plugin_id)?;

            let mut referenced_dirs = Vec::new();
            collect_referenced_local_dirs(
                &table,
                &crate_dir,
                &root_canon,
                source_dir,
                plugin_id,
                &mut glob_scan_budget,
                &mut referenced_dirs,
            )?;

            for next_dir in referenced_dirs {
                if visited_dirs.contains(&next_dir) {
                    continue;
                }
                let next_depth = depth + 1;
                if next_depth > MAX_MANIFEST_TRAVERSAL_DEPTH {
                    return Err(rust_policy_error(
                        source_dir,
                        plugin_id,
                        format!(
                            "local Cargo dependency/workspace traversal exceeded maximum depth ({MAX_MANIFEST_TRAVERSAL_DEPTH})"
                        ),
                    ));
                }
                if visited_dirs.len() >= MAX_VALIDATED_MANIFESTS {
                    return Err(rust_policy_error(
                        source_dir,
                        plugin_id,
                        format!(
                            "local Cargo dependency/workspace traversal exceeded maximum manifest count ({MAX_VALIDATED_MANIFESTS})"
                        ),
                    ));
                }
                visited_dirs.insert(next_dir.clone());
                queue.push_back((next_dir, next_depth));
            }
        }

        if !build_script_disabled && std::fs::symlink_metadata(crate_dir.join("build.rs")).is_ok() {
            return Err(rust_policy_error(
                source_dir,
                plugin_id,
                format!(
                    "Rust plugin source contains `build.rs` in {} without `build = false` under [package]; Cargo build scripts are forbidden for WASM plugins",
                    crate_dir.display()
                ),
            ));
        }
    }

    Ok(())
}

fn read_and_parse_cargo_toml(
    manifest_path: &Path,
    source_dir: &Path,
    plugin_id: &str,
) -> Result<toml::Table, BuildError> {
    let meta = std::fs::metadata(manifest_path).map_err(|err| {
        rust_policy_error(
            source_dir,
            plugin_id,
            format!("failed to inspect Cargo.toml before build: {err}"),
        )
    })?;
    if !meta.is_file() {
        return Err(rust_policy_error(
            source_dir,
            plugin_id,
            format!(
                "Cargo.toml at {} is not a regular file",
                manifest_path.display()
            ),
        ));
    }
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

    let content = std::fs::read_to_string(manifest_path).map_err(|err| {
        rust_policy_error(
            source_dir,
            plugin_id,
            format!("failed to read Cargo.toml before build: {err}"),
        )
    })?;

    toml::from_str::<toml::Table>(&content).map_err(|err| {
        rust_policy_error(
            source_dir,
            plugin_id,
            format!(
                "failed to parse Cargo.toml at {} as valid TOML: {err}",
                manifest_path.display()
            ),
        )
    })
}

/// Validates `[package].build` / `[project].build` and `[lib].proc-macro` / `proc_macro` policy
/// rules. Returns `true` iff `build` is explicitly `Boolean(false)`.
fn validate_manifest_policy(
    table: &toml::Table,
    source_dir: &Path,
    plugin_id: &str,
) -> Result<bool, BuildError> {
    if table.contains_key("package") && table.contains_key("project") {
        return Err(rust_policy_error(
            source_dir,
            plugin_id,
            "Cargo.toml cannot define both `[package]` and legacy `[project]` tables",
        ));
    }

    let mut build_script_disabled = false;

    for section in PACKAGE_TABLE_KEYS {
        if let Some(pkg_val) = table.get(*section) {
            let Some(pkg) = pkg_val.as_table() else {
                return Err(rust_policy_error(
                    source_dir,
                    plugin_id,
                    format!("Cargo.toml `[{section}]` must be a TOML table"),
                ));
            };
            if let Some(build_val) = pkg.get("build") {
                match build_val {
                    toml::Value::Boolean(false) => {
                        build_script_disabled = true;
                    }
                    toml::Value::Boolean(true) => {
                        return Err(rust_policy_error(
                            source_dir,
                            plugin_id,
                            format!(
                                "Cargo.toml sets `{section}.build = true`; Cargo build scripts are forbidden for WASM plugins"
                            ),
                        ));
                    }
                    toml::Value::String(script) => {
                        return Err(rust_policy_error(
                            source_dir,
                            plugin_id,
                            format!(
                                "Cargo.toml declares an explicit build script (`{section}.build = {script:?}`); Cargo build scripts are forbidden for WASM plugins"
                            ),
                        ));
                    }
                    other => {
                        return Err(rust_policy_error(
                            source_dir,
                            plugin_id,
                            format!(
                                "Cargo.toml sets invalid `{section}.build` value ({}); Cargo build scripts are forbidden for WASM plugins",
                                other.type_str()
                            ),
                        ));
                    }
                }
            }
        }
    }

    if let Some(lib_val) = table.get("lib") {
        let Some(lib) = lib_val.as_table() else {
            return Err(rust_policy_error(
                source_dir,
                plugin_id,
                "Cargo.toml `[lib]` must be a TOML table",
            ));
        };
        for key in ["proc-macro", "proc_macro"] {
            if let Some(val) = lib.get(key) {
                match val {
                    toml::Value::Boolean(false) => {}
                    toml::Value::Boolean(true) => {
                        return Err(rust_policy_error(
                            source_dir,
                            plugin_id,
                            format!(
                                "Cargo.toml enables `{key} = true` under [lib]; procedural macro crates are forbidden for WASM plugins"
                            ),
                        ));
                    }
                    other => {
                        return Err(rust_policy_error(
                            source_dir,
                            plugin_id,
                            format!(
                                "Cargo.toml sets non-boolean `{key}` ({}) under [lib]; procedural macro crates are forbidden for WASM plugins",
                                other.type_str()
                            ),
                        ));
                    }
                }
            }
        }
    }

    Ok(build_script_disabled)
}

/// Checks `.cargo/config*` in `crate_dir` and all intermediate ancestors up to `root_canon`.
fn check_cargo_config_chain(
    root_canon: &Path,
    crate_dir: &Path,
    source_dir: &Path,
    plugin_id: &str,
    checked_dirs: &mut HashSet<PathBuf>,
) -> Result<(), BuildError> {
    let mut current = Some(crate_dir);
    while let Some(dir) = current {
        if !dir.starts_with(root_canon) {
            break;
        }
        if checked_dirs.insert(dir.to_path_buf()) {
            reject_forbidden_cargo_config(dir, root_canon, source_dir, plugin_id)?;
        }
        if dir == root_canon {
            break;
        }
        current = dir.parent();
    }
    Ok(())
}

fn reject_forbidden_cargo_config(
    dir: &Path,
    root_canon: &Path,
    source_dir: &Path,
    plugin_id: &str,
) -> Result<(), BuildError> {
    let cargo_dir = dir.join(".cargo");
    let Ok(meta) = std::fs::symlink_metadata(&cargo_dir) else {
        return Ok(());
    };

    if meta.file_type().is_symlink() {
        let canon = std::fs::canonicalize(&cargo_dir).map_err(|err| {
            rust_policy_error(
                source_dir,
                plugin_id,
                format!(
                    "Rust plugin source contains unreadable `.cargo` symlink at {}: {err}",
                    cargo_dir.display()
                ),
            )
        })?;
        if !canon.starts_with(root_canon) {
            return Err(rust_policy_error(
                source_dir,
                plugin_id,
                format!(
                    "Rust plugin source contains `.cargo` symlink escaping plugin directory at {}",
                    cargo_dir.display()
                ),
            ));
        }
    }

    for rel in ["config.toml", "config"] {
        if std::fs::symlink_metadata(cargo_dir.join(rel)).is_ok() {
            return Err(rust_policy_error(
                source_dir,
                plugin_id,
                format!(
                    "Rust plugin source contains forbidden `.cargo/{rel}`; project-local Cargo config files are disallowed to prevent linker/rustc-wrapper/rustflags hijacking"
                ),
            ));
        }
    }

    if cargo_dir.is_dir() {
        let entries = std::fs::read_dir(&cargo_dir).map_err(|err| {
            rust_policy_error(
                source_dir,
                plugin_id,
                format!(
                    "failed to inspect `.cargo` directory at {}: {err}",
                    cargo_dir.display()
                ),
            )
        })?;
        for entry_res in entries {
            let entry = entry_res.map_err(|err| {
                rust_policy_error(
                    source_dir,
                    plugin_id,
                    format!(
                        "failed to read entry in `.cargo` directory at {}: {err}",
                        cargo_dir.display()
                    ),
                )
            })?;
            let name = entry.file_name();
            let lower = name.to_string_lossy().to_ascii_lowercase();
            if lower.starts_with("config") {
                return Err(rust_policy_error(
                    source_dir,
                    plugin_id,
                    format!(
                        "Rust plugin source contains forbidden `.cargo/{}`; project-local Cargo config files are disallowed to prevent linker/rustc-wrapper/rustflags hijacking",
                        name.to_string_lossy()
                    ),
                ));
            }
        }
    }

    Ok(())
}

fn collect_referenced_local_dirs(
    table: &toml::Table,
    crate_dir: &Path,
    root_canon: &Path,
    source_dir: &Path,
    plugin_id: &str,
    glob_scan_budget: &mut usize,
    out: &mut Vec<PathBuf>,
) -> Result<(), BuildError> {
    // 1. `[package].workspace` and legacy `[project].workspace`
    for section in PACKAGE_TABLE_KEYS {
        if let Some(pkg) = table.get(*section).and_then(toml::Value::as_table)
            && let Some(ws_val) = pkg.get("workspace")
        {
            let Some(ws_path) = ws_val.as_str() else {
                return Err(rust_policy_error(
                    source_dir,
                    plugin_id,
                    format!("Cargo.toml `[{section}].workspace` must be a string path"),
                ));
            };
            let resolved =
                resolve_contained_dir(crate_dir, ws_path, root_canon, source_dir, plugin_id)?;
            out.push(resolved);
        }
    }

    // 2. `[workspace].members`, `[workspace].default-members`, `[workspace.dependencies]`
    if let Some(ws_val) = table.get("workspace") {
        let Some(ws) = ws_val.as_table() else {
            return Err(rust_policy_error(
                source_dir,
                plugin_id,
                "Cargo.toml `[workspace]` must be a TOML table",
            ));
        };
        for key in ["members", "default-members"] {
            if let Some(members_val) = ws.get(key) {
                let Some(members) = members_val.as_array() else {
                    return Err(rust_policy_error(
                        source_dir,
                        plugin_id,
                        format!("Cargo.toml `[workspace].{key}` must be an array of strings"),
                    ));
                };
                for member_val in members {
                    let Some(pattern) = member_val.as_str() else {
                        return Err(rust_policy_error(
                            source_dir,
                            plugin_id,
                            format!("Cargo.toml `[workspace].{key}` entries must be strings"),
                        ));
                    };
                    collect_workspace_member_dirs(
                        crate_dir,
                        pattern,
                        root_canon,
                        source_dir,
                        plugin_id,
                        glob_scan_budget,
                        out,
                    )?;
                }
            }
        }
        if let Some(ws_deps_val) = ws.get("dependencies") {
            collect_dep_table_paths(
                ws_deps_val,
                "workspace.dependencies",
                crate_dir,
                root_canon,
                source_dir,
                plugin_id,
                out,
            )?;
        }
    }

    // 3. Top-level dependency tables
    for key in DEPENDENCY_TABLE_KEYS {
        if let Some(dep_val) = table.get(*key) {
            collect_dep_table_paths(
                dep_val, key, crate_dir, root_canon, source_dir, plugin_id, out,
            )?;
        }
    }

    // 4. `[target.<cfg>.<dep-table>]`
    if let Some(target_val) = table.get("target") {
        let Some(targets) = target_val.as_table() else {
            return Err(rust_policy_error(
                source_dir,
                plugin_id,
                "Cargo.toml `[target]` must be a TOML table",
            ));
        };
        for (target_spec, spec_val) in targets {
            let Some(spec_table) = spec_val.as_table() else {
                continue;
            };
            for key in DEPENDENCY_TABLE_KEYS {
                if let Some(dep_val) = spec_table.get(*key) {
                    let label = format!("target.{target_spec}.{key}");
                    collect_dep_table_paths(
                        dep_val, &label, crate_dir, root_canon, source_dir, plugin_id, out,
                    )?;
                }
            }
        }
    }

    // 5. `[patch.<registry>]`
    if let Some(patch_val) = table.get("patch") {
        let Some(patches) = patch_val.as_table() else {
            return Err(rust_policy_error(
                source_dir,
                plugin_id,
                "Cargo.toml `[patch]` must be a TOML table",
            ));
        };
        for (registry, reg_val) in patches {
            let label = format!("patch.{registry}");
            collect_dep_table_paths(
                reg_val, &label, crate_dir, root_canon, source_dir, plugin_id, out,
            )?;
        }
    }

    // 6. `[replace]` (legacy Cargo override table)
    if let Some(replace_val) = table.get("replace") {
        collect_dep_table_paths(
            replace_val,
            "replace",
            crate_dir,
            root_canon,
            source_dir,
            plugin_id,
            out,
        )?;
    }

    Ok(())
}

fn collect_dep_table_paths(
    val: &toml::Value,
    section_name: &str,
    crate_dir: &Path,
    root_canon: &Path,
    source_dir: &Path,
    plugin_id: &str,
    out: &mut Vec<PathBuf>,
) -> Result<(), BuildError> {
    let Some(deps) = val.as_table() else {
        return Err(rust_policy_error(
            source_dir,
            plugin_id,
            format!("Cargo.toml `[{section_name}]` must be a TOML table"),
        ));
    };
    for (dep_name, dep_spec) in deps {
        let Some(spec_table) = dep_spec.as_table() else {
            continue;
        };
        if let Some(path_val) = spec_table.get("path") {
            let Some(path_str) = path_val.as_str() else {
                return Err(rust_policy_error(
                    source_dir,
                    plugin_id,
                    format!(
                        "Cargo.toml dependency `{dep_name}` under `[{section_name}]` has non-string `path`"
                    ),
                ));
            };
            let resolved =
                resolve_contained_dir(crate_dir, path_str, root_canon, source_dir, plugin_id)?;
            out.push(resolved);
        }
    }
    Ok(())
}
