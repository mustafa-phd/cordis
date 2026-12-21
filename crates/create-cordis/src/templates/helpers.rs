use std::path::{Component, Path, PathBuf};

/// Returns `true` if `name` is a valid Cargo package name using O(n) ASCII byte checks
/// (zero `regex`).
pub fn is_valid_cargo_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Sanitizes an arbitrary project directory name into a valid Cargo package name
/// using O(n) ASCII byte scanning (zero `regex`).
pub fn to_valid_cargo_name(project_name: &str) -> String {
    let trimmed_input = project_name.trim();
    let mut sanitized = String::with_capacity(trimmed_input.len());
    let mut prev_dash = false;

    for b in trimmed_input.bytes() {
        let lower = b.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() || lower == b'_' {
            sanitized.push(lower as char);
            prev_dash = false;
        } else if !prev_dash && !sanitized.is_empty() {
            sanitized.push('-');
            prev_dash = true;
        }
    }

    let trimmed = sanitized.trim_matches(|c| c == '-' || c == '_');
    if trimmed.is_empty() {
        return "cordis-app".to_string();
    }
    if trimmed.as_bytes()[0].is_ascii_digit() {
        return format!("cordis-{trimmed}");
    }
    trimmed.to_string()
}

/// Renders template file contents using plain string replacement (zero `regex`).
pub fn render_template_contents(contents: &str, project_name: &str, crate_name: &str) -> String {
    contents
        .replace("{{project_name}}", project_name)
        .replace("{{crate_name}}", crate_name)
}

/// Validates that a template relative path is strictly relative, free of traversal,
/// NUL bytes, backslashes, or platform prefix components, and never contains a `.git`
/// path component (checked case-insensitively) at any depth.
pub fn validate_template_rel_path(rel_path: &str) -> Result<PathBuf, String> {
    if rel_path.is_empty() || rel_path.bytes().any(|b| b == 0 || b == b'\\') {
        return Err(format!("unsafe template path \"{rel_path}\""));
    }

    let mut clean = PathBuf::new();
    for comp in Path::new(rel_path).components() {
        match comp {
            Component::Normal(part) => {
                if part
                    .to_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case(".git"))
                {
                    return Err(format!("unsafe template path \"{rel_path}\""));
                }
                clean.push(part);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("unsafe template path \"{rel_path}\""));
            }
        }
    }

    if clean.as_os_str().is_empty() {
        return Err(format!("unsafe template path \"{rel_path}\""));
    }
    Ok(clean)
}
