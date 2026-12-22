//! Semver core version comparison and range checking.

fn parse_part(part: Option<&str>) -> f64 {
    let Some(raw) = part else {
        return 0.0;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return 0.0;
    }
    match trimmed.parse::<f64>() {
        Ok(n) if n.is_finite() => n,
        _ => 0.0,
    }
}

fn version_parts(version: &str) -> [f64; 3] {
    let core = version.split(['-', '+']).next().unwrap_or("");
    let mut iter = core.split('.');
    [
        parse_part(iter.next()),
        parse_part(iter.next()),
        parse_part(iter.next()),
    ]
}

/// Compare two versions of the form `major.minor.patch`, ignoring a prerelease or build suffix.
pub fn compare_versions(a: &str, b: &str) -> f64 {
    let x = version_parts(a);
    let y = version_parts(b);
    for i in 0..3 {
        let diff = x[i] - y[i];
        if diff != 0.0 {
            return diff;
        }
    }
    0.0
}

/// Whether a version is in the range `[min, max)`.
pub fn is_in_range(version: &str, min: &str, max: &str) -> bool {
    compare_versions(version, min) >= 0.0 && compare_versions(version, max) < 0.0
}
