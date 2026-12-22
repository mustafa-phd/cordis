use cordis_package_manager::pnpm_path::*;

#[test]
fn resolves_ref_to_relative() {
    assert_eq!(ref_to_relative("1.0.0", "alpha"), "alpha@1.0.0");
    assert_eq!(
        ref_to_relative("@scope/pkg@1.0.0", "alias"),
        "@scope/pkg@1.0.0"
    );
    assert_eq!(ref_to_relative("real@1.0.0", "alias"), "real@1.0.0");
    assert_eq!(
        ref_to_relative("1.0.0(peer@2.0.0)", "alpha"),
        "alpha@1.0.0(peer@2.0.0)"
    );
    assert_eq!(
        ref_to_relative("https://example.com/a@1.tgz", "alpha"),
        "alpha@https://example.com/a@1.tgz"
    );
}

#[test]
fn parses_dep_paths() {
    assert_eq!(
        parse_dep_path("alpha@1.0.0"),
        Some(ParsedDepPath {
            name: "alpha".into(),
            version: Some("1.0.0".into()),
            local: false,
        })
    );
    assert_eq!(
        parse_dep_path("/@scope/pkg@1.2.3-beta.1(peer@2.0.0)"),
        Some(ParsedDepPath {
            name: "@scope/pkg".into(),
            version: Some("1.2.3-beta.1".into()),
            local: false,
        })
    );
    assert_eq!(
        parse_dep_path("local@file:local"),
        Some(ParsedDepPath {
            name: "local".into(),
            version: None,
            local: true,
        })
    );
    assert_eq!(
        parse_dep_path("pkg@customReg:1.2.3"),
        Some(ParsedDepPath {
            name: "pkg".into(),
            version: Some("1.2.3".into()),
            local: false,
        })
    );
    assert_eq!(
        parse_dep_path("pkg@npm:1.2.3"),
        Some(ParsedDepPath {
            name: "pkg".into(),
            version: None,
            local: false,
        })
    );
    assert_eq!(parse_dep_path("no-at-sign"), None);
}

#[test]
fn matches_pnpm_dep_path_to_filename_rules() {
    for version in ["10.33.0", "11.28.5"] {
        assert_eq!(
            dep_path_to_filename(version, "peer-user@1.0.0(alpha@2.0.0)", 120),
            "peer-user@1.0.0_alpha@2.0.0"
        );
        assert_eq!(
            dep_path_to_filename(version, "Upper@1.0.0", 120),
            "Upper@1.0.0_2f38233065cbb506de7089bd7fce2421"
        );
    }

    // pnpm 11.28.0 escapes trailing dots and spaces and hashes
    let trailing_old = dep_path_to_filename("10.33.0", "foo@1.0.0.", 120);
    let trailing_new = dep_path_to_filename("11.28.0", "foo@1.0.0.", 120);
    assert_eq!(trailing_old, "foo@1.0.0.");
    assert!(trailing_new.starts_with("foo@1.0.0+_"));
    assert_eq!(trailing_new.len(), "foo@1.0.0+".len() + 33);

    // pnpm 11.28.5 disambiguates URLs that escape to the same name
    let a = dep_path_to_filename("11.28.5", "foo@https://example.com/a#b.tgz", 120);
    let b = dep_path_to_filename("11.28.5", "foo@https://example.com/a+b.tgz", 120);
    assert_ne!(a, b);
}

#[test]
fn detects_may_be_file_directory() {
    assert!(may_be_file_directory("file+local", 120));
    assert!(may_be_file_directory("dep@file+local", 120));
    let truncated = dep_path_to_filename(
        "10.33.0",
        "@review/a-long-local-package-name-beyond-the-limit@file:local",
        60,
    );
    assert!(!truncated.contains("file+"));
    assert!(may_be_file_directory(&truncated, 60));
    assert!(!may_be_file_directory("alpha@1.0.0", 60));
    assert!(!may_be_file_directory(
        "Upper@1.0.0_2f38233065cbb506de7089bd7fce2421",
        120
    ));
}

#[test]
fn hashes_empty_and_non_ascii_inputs_with_fips_180_4_prefix() {
    assert_eq!(sha256_hex_32(""), "e3b0c44298fc1c149afbf4c8996fb924");
    assert_eq!(
        sha256_hex_32("Upper@1.0.0"),
        "2f38233065cbb506de7089bd7fce2421"
    );
    assert_eq!(
        sha256_hex_32("café@1.0.0"),
        "2f6c1d0758947c20951bb410888b8026"
    );
    assert_eq!(
        sha256_hex_32("日本語@1.0.0"),
        "43acc5c01eba36ce733316794e39b4f4"
    );
}
