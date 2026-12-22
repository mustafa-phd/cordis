use cordis_package_manager::version::*;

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
