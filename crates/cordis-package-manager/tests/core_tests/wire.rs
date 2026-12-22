use cordis_package_manager::wire::*;
use serde::Serialize;

#[test]
fn postcard_wire_roundtrips_all_endpoints() {
    // normalize_changes_bytes
    let entries = vec![
        ("@scope/pkg".to_owned(), Some("^1.0.0".to_owned())),
        ("old".to_owned(), None),
    ];
    let norm_bytes = normalize_changes_bytes(&postcard::to_allocvec(&entries).unwrap()).unwrap();
    let norm_out: Vec<(String, Option<String>)> = postcard::from_bytes(&norm_bytes).unwrap();
    assert_eq!(norm_out, entries);

    let bad = vec![("../bad".to_owned(), Some("1.0.0".to_owned()))];
    assert!(normalize_changes_bytes(&postcard::to_allocvec(&bad).unwrap()).is_err());

    // apply_changes_bytes
    let manifest = ManifestValue::Object(vec![(
        "dependencies".to_owned(),
        ManifestValue::Object(vec![(
            "b".to_owned(),
            ManifestValue::String("1.0.0".to_owned()),
        )]),
    )]);
    let req = ApplyChangesRequest {
        manifest,
        changes: vec![("a".to_owned(), Some("2.0.0".to_owned()))],
    };
    let applied_bytes = apply_changes_bytes(&postcard::to_allocvec(&req).unwrap()).unwrap();
    let applied: ManifestValue = postcard::from_bytes(&applied_bytes).unwrap();
    assert_eq!(
        applied,
        ManifestValue::Object(vec![(
            "dependencies".to_owned(),
            ManifestValue::Object(vec![
                ("a".to_owned(), ManifestValue::String("2.0.0".to_owned())),
                ("b".to_owned(), ManifestValue::String("1.0.0".to_owned())),
            ]),
        )])
    );

    // stringify_manifest_bytes
    let original = "{\r\n  \"dependencies\": {\r\n    \"b\": \"1.0.0\"\r\n  }\r\n}\r\n";
    let str_req = StringifyManifestRequest {
        manifest: applied,
        original: original.to_owned(),
    };
    let str_bytes = stringify_manifest_bytes(&postcard::to_allocvec(&str_req).unwrap()).unwrap();
    let formatted: String = postcard::from_bytes(&str_bytes).unwrap();
    assert_eq!(
        formatted,
        "{\r\n  \"dependencies\": {\r\n    \"a\": \"2.0.0\",\r\n    \"b\": \"1.0.0\"\r\n  }\r\n}\r\n"
    );

    // parse_dep_path_bytes
    let dep_bytes =
        parse_dep_path_bytes(&postcard::to_allocvec("/@scope/pkg@1.2.3(peer@2.0.0)").unwrap())
            .unwrap();
    let parsed: Option<WireParsedDepPath> = postcard::from_bytes(&dep_bytes).unwrap();
    assert_eq!(
        parsed,
        Some(WireParsedDepPath {
            name: "@scope/pkg".to_owned(),
            version: Some("1.2.3".to_owned()),
            local: false,
        })
    );

    // parse_dep_path_batch_bytes
    let batch_input = vec![
        "/@scope/pkg@1.2.3(peer@2.0.0)",
        "local@file:../local",
        "invalid",
    ];
    let batch_bytes =
        parse_dep_path_batch_bytes(&postcard::to_allocvec(&batch_input).unwrap()).unwrap();
    let batch_out: Vec<Option<WireParsedDepPath>> = postcard::from_bytes(&batch_bytes).unwrap();
    assert_eq!(
        batch_out,
        vec![
            Some(WireParsedDepPath {
                name: "@scope/pkg".to_owned(),
                version: Some("1.2.3".to_owned()),
                local: false,
            }),
            Some(WireParsedDepPath {
                name: "local".to_owned(),
                version: None,
                local: true,
            }),
            None,
        ]
    );

    let empty_batch_input: Vec<&str> = Vec::new();
    let empty_batch_bytes =
        parse_dep_path_batch_bytes(&postcard::to_allocvec(&empty_batch_input).unwrap()).unwrap();
    let empty_batch_out: Vec<Option<WireParsedDepPath>> =
        postcard::from_bytes(&empty_batch_bytes).unwrap();
    assert!(empty_batch_out.is_empty());

    // split_name_bytes
    let split_bytes =
        split_name_bytes(&postcard::to_allocvec("@scope/pkg@1.0.0").unwrap()).unwrap();
    let pair: (String, String) = postcard::from_bytes(&split_bytes).unwrap();
    assert_eq!(pair, ("@scope/pkg".to_owned(), "1.0.0".to_owned()));

    // diff_state_bytes
    let diff_req = WireDiffStateRequest {
        before: Vec::new(),
        after: vec![(
            "node_modules/alpha".to_owned(),
            WirePackageState {
                name: "alpha".to_owned(),
                version: Some("1.0.0".to_owned()),
                resolution: "sha-1".to_owned(),
                local: false,
                realpath: "/proj/node_modules/alpha".to_owned(),
            },
        )],
    };
    let diff_bytes = diff_state_bytes(&postcard::to_allocvec(&diff_req).unwrap()).unwrap();
    let diff: WireStateDiff = postcard::from_bytes(&diff_bytes).unwrap();
    assert_eq!(diff.added.len(), 1);
    assert_eq!(diff.added[0].name, "alpha");

    // parse_lock_versions_bytes
    let lock = "# yarn lockfile v1\n\nalpha@^1.0.0:\n  version \"1.2.3\"\n";
    let lock_bytes = parse_lock_versions_bytes(&postcard::to_allocvec(lock).unwrap()).unwrap();
    let versions: Vec<(String, String)> = postcard::from_bytes(&lock_bytes).unwrap();
    assert_eq!(
        versions,
        vec![("alpha@^1.0.0".to_owned(), "1.2.3".to_owned())]
    );
}

#[test]
fn postcard_wire_endpoints_reject_trailing_bytes() {
    fn with_trailing<T: Serialize + ?Sized>(value: &T) -> Vec<u8> {
        let mut bytes = postcard::to_allocvec(value).unwrap();
        bytes.push(0xFF);
        bytes
    }

    let entries = vec![("pkg".to_owned(), Some("1.0.0".to_owned()))];
    assert!(normalize_changes_bytes(&with_trailing(&entries)).is_err());

    let apply_req = ApplyChangesRequest {
        manifest: ManifestValue::Object(Vec::new()),
        changes: Vec::new(),
    };
    assert!(apply_changes_bytes(&with_trailing(&apply_req)).is_err());

    let str_req = StringifyManifestRequest {
        manifest: ManifestValue::Object(Vec::new()),
        original: "{}\n".to_owned(),
    };
    assert!(stringify_manifest_bytes(&with_trailing(&str_req)).is_err());

    assert!(parse_dep_path_bytes(&with_trailing("/pkg@1.0.0")).is_err());
    assert!(parse_dep_path_batch_bytes(&with_trailing(&vec!["/pkg@1.0.0"])).is_err());
    assert!(split_name_bytes(&with_trailing("pkg@1.0.0")).is_err());

    let diff_req = WireDiffStateRequest {
        before: Vec::new(),
        after: Vec::new(),
    };
    assert!(diff_state_bytes(&with_trailing(&diff_req)).is_err());

    assert!(parse_lock_versions_bytes(&with_trailing("")).is_err());
}

#[test]
fn postcard_roundtrips_lockfile_network_modes_and_wire_install_options() {
    for mode in [LockfileMode::Mutable, LockfileMode::Frozen] {
        let encoded = postcard::to_allocvec(&mode).unwrap();
        let decoded: LockfileMode = decode_exact(&encoded).unwrap();
        assert_eq!(decoded, mode);
    }

    for mode in [
        NetworkMode::Online,
        NetworkMode::PreferOffline,
        NetworkMode::Offline,
    ] {
        let encoded = postcard::to_allocvec(&mode).unwrap();
        let decoded: NetworkMode = decode_exact(&encoded).unwrap();
        assert_eq!(decoded, mode);
    }

    let cases = [
        WireInstallOptions::default(),
        WireInstallOptions::frozen(),
        WireInstallOptions::offline(),
        WireInstallOptions::frozen_offline(),
        WireInstallOptions {
            lockfile_mode: LockfileMode::Mutable,
            network_mode: NetworkMode::PreferOffline,
            default_section: DependencySection::DevDependencies,
        },
        WireInstallOptions {
            lockfile_mode: LockfileMode::Frozen,
            network_mode: NetworkMode::PreferOffline,
            default_section: DependencySection::OptionalDependencies,
        },
    ];
    for opts in cases {
        let encoded = postcard::to_allocvec(&opts).unwrap();
        let decoded: WireInstallOptions = decode_exact(&encoded).unwrap();
        assert_eq!(decoded, opts);
    }

    assert_eq!(LockfileMode::default(), LockfileMode::Mutable);
    assert_eq!(NetworkMode::default(), NetworkMode::Online);
    assert_eq!(
        WireInstallOptions::default(),
        WireInstallOptions {
            lockfile_mode: LockfileMode::Mutable,
            network_mode: NetworkMode::Online,
            default_section: DependencySection::Dependencies,
        }
    );
}

#[test]
fn postcard_roundtrips_why_report_and_outdated_entry() {
    let report = WhyReport {
        target: "leaf".to_owned(),
        paths: vec![
            WhyPath {
                nodes: vec![
                    WhyNode {
                        name: "leaf".to_owned(),
                        version: Some("1.0.0".to_owned()),
                        realpath: "/proj/node_modules/leaf".to_owned(),
                    },
                    WhyNode {
                        name: "mid".to_owned(),
                        version: Some("2.1.0".to_owned()),
                        realpath: "/proj/node_modules/mid".to_owned(),
                    },
                ],
                reaches_root: true,
            },
            WhyPath {
                nodes: vec![WhyNode {
                    name: "leaf".to_owned(),
                    version: None,
                    realpath: "/proj/node_modules/other/node_modules/leaf".to_owned(),
                }],
                reaches_root: false,
            },
        ],
    };
    let encoded_report = postcard::to_allocvec(&report).unwrap();
    let decoded_report: WhyReport = decode_exact(&encoded_report).unwrap();
    assert_eq!(decoded_report, report);

    let mut trailing_report = encoded_report;
    trailing_report.push(0x00);
    assert!(decode_exact::<WhyReport>(&trailing_report).is_err());

    let outdated = vec![
        OutdatedEntry {
            name: "@scope/pkg".to_owned(),
            current: Some("1.0.0".to_owned()),
            wanted: Some("1.2.0".to_owned()),
            latest: Some("2.0.0".to_owned()),
            dependency_type: Some("dependencies".to_owned()),
        },
        OutdatedEntry {
            name: "uninstalled".to_owned(),
            current: None,
            wanted: Some("3.0.0".to_owned()),
            latest: Some("3.1.0".to_owned()),
            dependency_type: None,
        },
    ];
    let encoded_outdated = postcard::to_allocvec(&outdated).unwrap();
    let decoded_outdated: Vec<OutdatedEntry> = decode_exact(&encoded_outdated).unwrap();
    assert_eq!(decoded_outdated, outdated);

    let mut trailing_outdated = encoded_outdated;
    trailing_outdated.push(0xFF);
    assert!(decode_exact::<Vec<OutdatedEntry>>(&trailing_outdated).is_err());
}

#[test]
fn postcard_roundtrips_and_rejects_trailing_bytes_for_audit_types() {
    for severity in [
        AuditSeverity::Info,
        AuditSeverity::Low,
        AuditSeverity::Moderate,
        AuditSeverity::High,
        AuditSeverity::Critical,
    ] {
        let encoded = postcard::to_allocvec(&severity).unwrap();
        let decoded: AuditSeverity = decode_exact(&encoded).unwrap();
        assert_eq!(decoded, severity);
        let mut trailing = encoded;
        trailing.push(0x01);
        assert!(decode_exact::<AuditSeverity>(&trailing).is_err());
    }

    for scope in [AuditScope::All, AuditScope::Prod] {
        let encoded = postcard::to_allocvec(&scope).unwrap();
        let decoded: AuditScope = decode_exact(&encoded).unwrap();
        assert_eq!(decoded, scope);
        let mut trailing = encoded;
        trailing.push(0x02);
        assert!(decode_exact::<AuditScope>(&trailing).is_err());
    }

    let advisory = AuditAdvisory {
        id: Some("GHSA-jf85-cpcp-j695".to_owned()),
        package: "lodash".to_owned(),
        severity: AuditSeverity::High,
        title: "Prototype Pollution in lodash".to_owned(),
        url: Some("https://github.com/advisories/GHSA-jf85-cpcp-j695".to_owned()),
        vulnerable_versions: Some("<4.17.21".to_owned()),
        patched_versions: Some(">=4.17.21".to_owned()),
        fix_available: true,
        cves: vec!["CVE-2020-8203".to_owned()],
        paths: vec!["app>lodash".to_owned()],
    };
    let encoded_adv = postcard::to_allocvec(&advisory).unwrap();
    let decoded_adv: AuditAdvisory = decode_exact(&encoded_adv).unwrap();
    assert_eq!(decoded_adv, advisory);
    let mut trailing_adv = encoded_adv;
    trailing_adv.push(0xFF);
    assert!(decode_exact::<AuditAdvisory>(&trailing_adv).is_err());

    let mut summary = AuditSummary::default();
    summary.record(AuditSeverity::High);
    summary.record(AuditSeverity::Critical);
    assert_eq!(summary.high, 1);
    assert_eq!(summary.critical, 1);
    assert_eq!(summary.total, 2);
    let encoded_sum = postcard::to_allocvec(&summary).unwrap();
    let decoded_sum: AuditSummary = decode_exact(&encoded_sum).unwrap();
    assert_eq!(decoded_sum, summary);
    let mut trailing_sum = encoded_sum;
    trailing_sum.push(0x00);
    assert!(decode_exact::<AuditSummary>(&trailing_sum).is_err());

    let report = AuditReport {
        advisories: vec![advisory],
        summary,
        scope: AuditScope::Prod,
        min_severity: Some(AuditSeverity::Moderate),
        threshold_exceeded: true,
    };
    let encoded_rep = postcard::to_allocvec(&report).unwrap();
    let decoded_rep: AuditReport = decode_exact(&encoded_rep).unwrap();
    assert_eq!(decoded_rep, report);
    let mut trailing_rep = encoded_rep;
    trailing_rep.push(0xAB);
    assert!(decode_exact::<AuditReport>(&trailing_rep).is_err());

    for opts in [
        WireAuditOptions::default(),
        WireAuditOptions {
            scope: AuditScope::Prod,
            min_severity: Some(AuditSeverity::High),
        },
    ] {
        let encoded_opts = postcard::to_allocvec(&opts).unwrap();
        let decoded_opts: WireAuditOptions = decode_exact(&encoded_opts).unwrap();
        assert_eq!(decoded_opts, opts);
        let mut trailing_opts = encoded_opts;
        trailing_opts.push(0xCD);
        assert!(decode_exact::<WireAuditOptions>(&trailing_opts).is_err());
    }
}

#[test]
fn postcard_roundtrips_sectioned_changes_update_tree_and_duplicates() {
    fn with_trailing<T: Serialize + ?Sized>(value: &T) -> Vec<u8> {
        let mut bytes = postcard::to_allocvec(value).unwrap();
        bytes.push(0xEE);
        bytes
    }

    // DependencySection & UpdateMode & WireUpdateOptions
    for sec in [
        DependencySection::Dependencies,
        DependencySection::DevDependencies,
        DependencySection::OptionalDependencies,
    ] {
        let enc = postcard::to_allocvec(&sec).unwrap();
        assert_eq!(decode_exact::<DependencySection>(&enc).unwrap(), sec);
        assert!(decode_exact::<DependencySection>(&with_trailing(&sec)).is_err());
    }

    for mode in [UpdateMode::Range, UpdateMode::Latest] {
        let enc = postcard::to_allocvec(&mode).unwrap();
        assert_eq!(decode_exact::<UpdateMode>(&enc).unwrap(), mode);
        assert!(decode_exact::<UpdateMode>(&with_trailing(&mode)).is_err());
    }

    for opts in [
        WireUpdateOptions::default(),
        WireUpdateOptions::latest(),
        WireUpdateOptions::offline(),
    ] {
        let enc = postcard::to_allocvec(&opts).unwrap();
        assert_eq!(decode_exact::<WireUpdateOptions>(&enc).unwrap(), opts);
        assert!(decode_exact::<WireUpdateOptions>(&with_trailing(&opts)).is_err());
    }

    // normalize_sectioned_changes_bytes & apply_sectioned_changes_bytes
    let changes = vec![
        DependencyChange::add("vitest", "^3.0.0", DependencySection::DevDependencies),
        DependencyChange::add(
            "fsevents",
            "^2.3.0",
            DependencySection::OptionalDependencies,
        ),
    ];
    let norm_bytes =
        normalize_sectioned_changes_bytes(&postcard::to_allocvec(&changes).unwrap()).unwrap();
    let norm_out: Vec<DependencyChange> = decode_exact(&norm_bytes).unwrap();
    assert_eq!(norm_out, changes);
    assert!(normalize_sectioned_changes_bytes(&with_trailing(&changes)).is_err());

    let req = ApplySectionedChangesRequest {
        manifest: ManifestValue::Object(vec![(
            "name".to_owned(),
            ManifestValue::String("demo".to_owned()),
        )]),
        changes,
    };
    let applied_bytes =
        apply_sectioned_changes_bytes(&postcard::to_allocvec(&req).unwrap()).unwrap();
    let applied: ManifestValue = decode_exact(&applied_bytes).unwrap();
    assert!(applied.get("devDependencies").is_some());
    assert!(applied.get("optionalDependencies").is_some());
    assert!(apply_sectioned_changes_bytes(&with_trailing(&req)).is_err());

    // TreeOptions & TreeReport
    let tree_opts = TreeOptions {
        max_depth: Some(2),
        root_package: Some("app".to_owned()),
    };
    let enc_to = postcard::to_allocvec(&tree_opts).unwrap();
    assert_eq!(decode_exact::<TreeOptions>(&enc_to).unwrap(), tree_opts);
    assert!(decode_exact::<TreeOptions>(&with_trailing(&tree_opts)).is_err());

    let tree_report = TreeReport {
        roots: vec![TreeNode {
            name: "app".to_owned(),
            version: Some("1.0.0".to_owned()),
            realpath: "/proj/node_modules/app".to_owned(),
            deduped: false,
            cycle: false,
            children: vec![TreeNode {
                name: "shared".to_owned(),
                version: Some("2.0.0".to_owned()),
                realpath: "/proj/node_modules/shared".to_owned(),
                deduped: true,
                cycle: false,
                children: Vec::new(),
            }],
        }],
    };
    let enc_tr = postcard::to_allocvec(&tree_report).unwrap();
    assert_eq!(decode_exact::<TreeReport>(&enc_tr).unwrap(), tree_report);
    assert!(decode_exact::<TreeReport>(&with_trailing(&tree_report)).is_err());

    // DuplicatesReport
    let dup_report = DuplicatesReport {
        duplicates: vec![DuplicatePackage {
            name: "lodash".to_owned(),
            instances: vec![
                DuplicateInstance {
                    version: Some("4.17.20".to_owned()),
                    realpath: "/proj/node_modules/a/node_modules/lodash".to_owned(),
                    is_root: false,
                },
                DuplicateInstance {
                    version: Some("4.17.21".to_owned()),
                    realpath: "/proj/node_modules/lodash".to_owned(),
                    is_root: true,
                },
            ],
        }],
    };
    let enc_dr = postcard::to_allocvec(&dup_report).unwrap();
    assert_eq!(
        decode_exact::<DuplicatesReport>(&enc_dr).unwrap(),
        dup_report
    );
    assert!(decode_exact::<DuplicatesReport>(&with_trailing(&dup_report)).is_err());
}
