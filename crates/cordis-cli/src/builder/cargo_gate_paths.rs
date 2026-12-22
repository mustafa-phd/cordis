use std::path::{Component, Path, PathBuf};

use super::cargo_gate::{MAX_GLOB_SCAN_ENTRIES, MAX_MANIFEST_TRAVERSAL_DEPTH, rust_policy_error};
use super::types::BuildError;

pub(super) fn resolve_contained_dir(
    base_dir: &Path,
    rel_path: &str,
    root_canon: &Path,
    source_dir: &Path,
    plugin_id: &str,
) -> Result<PathBuf, BuildError> {
    if rel_path.is_empty() || rel_path.as_bytes().contains(&0) {
        return Err(rust_policy_error(
            source_dir,
            plugin_id,
            format!("Cargo.toml contains invalid local path `{rel_path}`"),
        ));
    }
    let path = Path::new(rel_path);
    if path.is_absolute()
        || rel_path.starts_with('/')
        || rel_path.starts_with('\\')
        || path
            .components()
            .any(|c| matches!(c, Component::Prefix(_) | Component::RootDir))
    {
        return Err(rust_policy_error(
            source_dir,
            plugin_id,
            format!("Cargo.toml local path `{rel_path}` escapes plugin source directory"),
        ));
    }

    let joined = base_dir.join(path);
    let canon = std::fs::canonicalize(&joined).map_err(|err| {
        rust_policy_error(
            source_dir,
            plugin_id,
            format!(
                "Cargo.toml local path `{rel_path}` (resolved from {}) could not be validated: {err}",
                base_dir.display()
            ),
        )
    })?;
    if !canon.starts_with(root_canon) {
        return Err(rust_policy_error(
            source_dir,
            plugin_id,
            format!("Cargo.toml local path `{rel_path}` escapes plugin source directory"),
        ));
    }
    if !canon.is_dir() {
        return Err(rust_policy_error(
            source_dir,
            plugin_id,
            format!("Cargo.toml local path `{rel_path}` is not a directory"),
        ));
    }
    Ok(canon)
}

fn has_glob_meta(pattern: &str) -> bool {
    pattern.bytes().any(|b| matches!(b, b'*' | b'?' | b'['))
}

pub(super) fn collect_workspace_member_dirs(
    base_dir: &Path,
    pattern: &str,
    root_canon: &Path,
    source_dir: &Path,
    plugin_id: &str,
    glob_scan_budget: &mut usize,
    out: &mut Vec<PathBuf>,
) -> Result<(), BuildError> {
    if !has_glob_meta(pattern) {
        let resolved = resolve_contained_dir(base_dir, pattern, root_canon, source_dir, plugin_id)?;
        out.push(resolved);
        return Ok(());
    }

    if pattern.is_empty()
        || pattern.as_bytes().contains(&0)
        || pattern.starts_with('/')
        || pattern.starts_with('\\')
        || pattern.contains('\\')
    {
        return Err(rust_policy_error(
            source_dir,
            plugin_id,
            format!(
                "Cargo.toml workspace member pattern `{pattern}` escapes plugin source directory"
            ),
        ));
    }

    let mut segments: Vec<&str> = Vec::new();
    for seg in pattern.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(rust_policy_error(
                source_dir,
                plugin_id,
                format!(
                    "Cargo.toml workspace member pattern `{pattern}` contains forbidden `..` segment"
                ),
            ));
        }
        segments.push(seg);
    }

    if segments.is_empty() {
        out.push(base_dir.to_path_buf());
        return Ok(());
    }

    expand_glob_segments(
        base_dir,
        &segments,
        0,
        root_canon,
        source_dir,
        plugin_id,
        glob_scan_budget,
        out,
    )
}

#[allow(clippy::too_many_arguments)]
fn expand_glob_segments(
    current_dir: &Path,
    segments: &[&str],
    depth: usize,
    root_canon: &Path,
    source_dir: &Path,
    plugin_id: &str,
    glob_scan_budget: &mut usize,
    out: &mut Vec<PathBuf>,
) -> Result<(), BuildError> {
    if segments.is_empty() {
        let canon = std::fs::canonicalize(current_dir).map_err(|err| {
            rust_policy_error(
                source_dir,
                plugin_id,
                format!(
                    "failed to resolve workspace member directory {}: {err}",
                    current_dir.display()
                ),
            )
        })?;
        if !canon.starts_with(root_canon) {
            return Err(rust_policy_error(
                source_dir,
                plugin_id,
                format!(
                    "workspace member directory {} escapes plugin source directory",
                    current_dir.display()
                ),
            ));
        }
        if canon.is_dir() {
            out.push(canon);
        }
        return Ok(());
    }

    if depth > MAX_MANIFEST_TRAVERSAL_DEPTH {
        return Err(rust_policy_error(
            source_dir,
            plugin_id,
            format!(
                "workspace member glob traversal exceeded maximum depth ({MAX_MANIFEST_TRAVERSAL_DEPTH})"
            ),
        ));
    }

    let seg = segments[0];
    let rest = &segments[1..];

    if seg == "**" {
        // Match zero directories
        expand_glob_segments(
            current_dir,
            rest,
            depth,
            root_canon,
            source_dir,
            plugin_id,
            glob_scan_budget,
            out,
        )?;
        // Match one or more directories
        let entries = match std::fs::read_dir(current_dir) {
            Ok(rd) => rd,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(rust_policy_error(
                    source_dir,
                    plugin_id,
                    format!(
                        "failed to scan workspace directory {}: {err}",
                        current_dir.display()
                    ),
                ));
            }
        };
        for entry_res in entries {
            consume_glob_budget(glob_scan_budget, source_dir, plugin_id)?;
            let entry = entry_res.map_err(|err| {
                rust_policy_error(
                    source_dir,
                    plugin_id,
                    format!(
                        "failed to read workspace directory entry in {}: {err}",
                        current_dir.display()
                    ),
                )
            })?;
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            let child = entry.path();
            if let Some(child_canon) =
                validate_glob_child_dir(&child, root_canon, source_dir, plugin_id)?
            {
                if name_str == "target" || name_str == ".git" {
                    return Err(rust_policy_error(
                        source_dir,
                        plugin_id,
                        format!(
                            "workspace member glob matched forbidden directory `{name_str}` at {}; place workspace members outside `target/` and `.git/`",
                            child.display()
                        ),
                    ));
                }
                expand_glob_segments(
                    &child_canon,
                    segments,
                    depth + 1,
                    root_canon,
                    source_dir,
                    plugin_id,
                    glob_scan_budget,
                    out,
                )?;
            }
        }
        return Ok(());
    }

    if !has_glob_meta(seg) {
        let child = current_dir.join(seg);
        if std::fs::symlink_metadata(&child).is_err() {
            return Ok(());
        }
        if let Some(child_canon) =
            validate_glob_child_dir(&child, root_canon, source_dir, plugin_id)?
        {
            expand_glob_segments(
                &child_canon,
                rest,
                depth + 1,
                root_canon,
                source_dir,
                plugin_id,
                glob_scan_budget,
                out,
            )?;
        }
        return Ok(());
    }

    let entries = match std::fs::read_dir(current_dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(rust_policy_error(
                source_dir,
                plugin_id,
                format!(
                    "failed to scan workspace directory {}: {err}",
                    current_dir.display()
                ),
            ));
        }
    };

    for entry_res in entries {
        consume_glob_budget(glob_scan_budget, source_dir, plugin_id)?;
        let entry = entry_res.map_err(|err| {
            rust_policy_error(
                source_dir,
                plugin_id,
                format!(
                    "failed to read workspace directory entry in {}: {err}",
                    current_dir.display()
                ),
            )
        })?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !glob_segment_matches(seg, &name_str) {
            continue;
        }
        let child = entry.path();
        if let Some(child_canon) =
            validate_glob_child_dir(&child, root_canon, source_dir, plugin_id)?
        {
            if name_str == "target" || name_str == ".git" {
                return Err(rust_policy_error(
                    source_dir,
                    plugin_id,
                    format!(
                        "workspace member glob matched forbidden directory `{name_str}` at {}; place workspace members outside `target/` and `.git/`",
                        child.display()
                    ),
                ));
            }
            expand_glob_segments(
                &child_canon,
                rest,
                depth + 1,
                root_canon,
                source_dir,
                plugin_id,
                glob_scan_budget,
                out,
            )?;
        }
    }

    Ok(())
}

fn consume_glob_budget(
    budget: &mut usize,
    source_dir: &Path,
    plugin_id: &str,
) -> Result<(), BuildError> {
    if *budget == 0 {
        return Err(rust_policy_error(
            source_dir,
            plugin_id,
            format!(
                "workspace member glob traversal exceeded maximum entry scan limit ({MAX_GLOB_SCAN_ENTRIES})"
            ),
        ));
    }
    *budget -= 1;
    Ok(())
}

fn validate_glob_child_dir(
    child: &Path,
    root_canon: &Path,
    source_dir: &Path,
    plugin_id: &str,
) -> Result<Option<PathBuf>, BuildError> {
    let meta = std::fs::symlink_metadata(child).map_err(|err| {
        rust_policy_error(
            source_dir,
            plugin_id,
            format!("failed to inspect {}: {err}", child.display()),
        )
    })?;
    if !meta.file_type().is_dir() && !meta.file_type().is_symlink() {
        return Ok(None);
    }
    let canon = std::fs::canonicalize(child).map_err(|err| {
        rust_policy_error(
            source_dir,
            plugin_id,
            format!(
                "failed to resolve workspace member path {}: {err}",
                child.display()
            ),
        )
    })?;
    if !canon.starts_with(root_canon) {
        return Err(rust_policy_error(
            source_dir,
            plugin_id,
            format!(
                "workspace member path {} escapes plugin source directory",
                child.display()
            ),
        ));
    }
    if canon.is_dir() {
        Ok(Some(canon))
    } else {
        Ok(None)
    }
}

/// Iterative zero-regex glob matcher for a single path segment (`*`, `?`, `[abc]`, `[a-z]`).
fn glob_segment_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if pi < p.len() && p[pi] == '?' {
            pi += 1;
            ti += 1;
        } else if pi < p.len()
            && p[pi] == '['
            && let Some((matched, next_pi)) = match_char_class(&p, pi, t[ti])
        {
            if matched {
                pi = next_pi;
                ti += 1;
            } else if let Some(sp) = star_pi {
                pi = sp + 1;
                star_ti += 1;
                ti = star_ti;
            } else {
                return false;
            }
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn match_char_class(p: &[char], start: usize, ch: char) -> Option<(bool, usize)> {
    let mut i = start + 1;
    if i >= p.len() {
        return None;
    }
    let negated = p[i] == '!' || p[i] == '^';
    if negated {
        i += 1;
    }
    let mut matched = false;
    while i < p.len() {
        if p[i] == ']' {
            let result = if negated { !matched } else { matched };
            return Some((result, i + 1));
        }
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            if ch >= p[i] && ch <= p[i + 2] {
                matched = true;
            }
            i += 3;
        } else {
            if ch == p[i] {
                matched = true;
            }
            i += 1;
        }
    }
    None
}
