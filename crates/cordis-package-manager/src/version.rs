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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_major_minor_patch() {
        assert!(compare_versions("1.0.0", "2.0.0") < 0.0);
        assert!(compare_versions("2.0.0", "1.0.0") > 0.0);
        assert_eq!(compare_versions("1.2.3", "1.2.3"), 0.0);
        assert_eq!(compare_versions("10.33.0", "10.32.9"), 1.0);
        assert_eq!(compare_versions("11.28.5", "11.28.0"), 5.0);
    }

    #[test]
    fn ignores_prerelease_and_build_suffixes() {
        assert_eq!(compare_versions("1.2.3-alpha.1", "1.2.3+build.5"), 0.0);
        assert_eq!(compare_versions("11.28.5-rc.0", "11.28.5"), 0.0);
    }

    #[test]
    fn handles_missing_or_non_numeric_segments() {
        assert_eq!(compare_versions("1.2", "1.2.0"), 0.0);
        assert_eq!(compare_versions("1", "1.0.0"), 0.0);
        assert_eq!(compare_versions("abc", "0.0.0"), 0.0);
    }

    #[test]
    fn checks_half_open_range() {
        assert!(is_in_range("10.0.0", "10.0.0", "12.0.0"));
        assert!(is_in_range("10.33.0", "10.0.0", "12.0.0"));
        assert!(is_in_range("11.99.99", "10.0.0", "12.0.0"));
        assert!(!is_in_range("9.9.9", "10.0.0", "12.0.0"));
        assert!(!is_in_range("12.0.0", "10.0.0", "12.0.0"));
        assert!(!is_in_range("12.0.1", "10.0.0", "12.0.0"));
    }
}
