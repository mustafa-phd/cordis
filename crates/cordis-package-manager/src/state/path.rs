use std::path::Path;

use super::types::{InstallState, PackageState, Target};

/// Insert an isolated-layout package into `state` using a POSIX relative location key.
pub fn insert_isolated_target(
    state: &mut InstallState,
    real_root: &Path,
    path: &Path,
    target: Target,
) {
    let rel = relative_posix(real_root, path);
    let resolution = if target.local {
        format!("link:{}", target.realpath)
    } else {
        target.realpath.clone()
    };
    state.insert(
        rel,
        PackageState {
            name: target.name,
            version: target.version,
            resolution,
            local: target.local,
            realpath: target.realpath,
        },
    );
}

/// Compute a POSIX relative path (`/` separators) from `base` to `target`.
pub fn relative_posix(base: &Path, target: &Path) -> String {
    use std::path::Component;
    let base_parts: Vec<Component<'_>> = base.components().collect();
    let target_parts: Vec<Component<'_>> = target.components().collect();
    let mut common = 0;
    while common < base_parts.len()
        && common < target_parts.len()
        && base_parts[common] == target_parts[common]
    {
        common += 1;
    }
    let mut parts: Vec<String> = Vec::new();
    for comp in &base_parts[common..] {
        if matches!(comp, Component::Normal(_)) {
            parts.push("..".to_string());
        }
    }
    for comp in &target_parts[common..] {
        match comp {
            Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
            Component::ParentDir => parts.push("..".to_string()),
            _ => {}
        }
    }
    parts.join("/")
}

/// Split a specifier `<name>@<rest>`, whose name may be scoped.
pub fn split_name(spec: &str) -> (String, String) {
    let start = usize::from(spec.starts_with('@'));
    if start >= spec.len() {
        return (spec.to_string(), String::new());
    }
    let Some(offset) = spec[start..].find('@') else {
        return (spec.to_string(), String::new());
    };
    let index = start + offset;
    if index == 0 {
        return (spec.to_string(), String::new());
    }
    (spec[..index].to_string(), spec[index + 1..].to_string())
}

/// The dependency name slice of a location, i.e. the path below its last `node_modules/` folder.
#[inline]
pub fn name_of_str(location: &str) -> &str {
    const MARKER: &str = "node_modules/";
    match location.rfind(MARKER) {
        Some(index) => &location[index + MARKER.len()..],
        None => location,
    }
}

/// The dependency name of a location, i.e. the path below its last `node_modules/` folder.
pub fn name_of(location: &str) -> String {
    name_of_str(location).to_string()
}
