use cordis_package_manager::manifest::*;

fn obj(entries: Vec<(&str, ManifestValue)>) -> ManifestValue {
    ManifestValue::Object(entries.into_iter().map(|(k, v)| (k.into(), v)).collect())
}

fn s(v: &str) -> ManifestValue {
    ManifestValue::String(v.into())
}

#[test]
fn updates_dependency_in_declaring_field_or_adds_to_dependencies() {
    let mut manifest = obj(vec![
        ("dependencies", obj(vec![("a", s("1"))])),
        ("devDependencies", obj(vec![("b", s("1"))])),
    ]);
    apply_changes(
        &mut manifest,
        &[
            ("b".into(), Some("2".into())),
            ("c".into(), Some("1".into())),
        ],
    );
    assert_eq!(
        manifest,
        obj(vec![
            ("dependencies", obj(vec![("a", s("1")), ("c", s("1"))])),
            ("devDependencies", obj(vec![("b", s("2"))])),
        ])
    );
}

#[test]
fn removes_dependency_from_every_field_except_peer() {
    let mut manifest = obj(vec![
        ("dependencies", obj(vec![("a", s("1"))])),
        ("optionalDependencies", obj(vec![("a", s("1"))])),
        ("peerDependencies", obj(vec![("a", s("1"))])),
    ]);
    apply_changes(&mut manifest, &[("a".into(), None)]);
    assert_eq!(
        manifest,
        obj(vec![
            ("dependencies", obj(vec![])),
            ("optionalDependencies", obj(vec![])),
            ("peerDependencies", obj(vec![("a", s("1"))])),
        ])
    );
}

#[test]
fn keeps_sorted_field_sorted_and_unsorted_field_unsorted() {
    let mut manifest = obj(vec![
        ("dependencies", obj(vec![("b", s("1")), ("d", s("1"))])),
        ("devDependencies", obj(vec![("z", s("1")), ("y", s("1"))])),
    ]);
    apply_changes(
        &mut manifest,
        &[
            ("c".into(), Some("1".into())),
            ("a".into(), Some("1".into())),
        ],
    );
    let dep_keys: Vec<&str> = manifest
        .get("dependencies")
        .unwrap()
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, _)| k.as_str())
        .collect();
    assert_eq!(dep_keys, vec!["a", "b", "c", "d"]);
    let dev_keys: Vec<&str> = manifest
        .get("devDependencies")
        .unwrap()
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, _)| k.as_str())
        .collect();
    assert_eq!(dev_keys, vec!["z", "y"]);
}

#[test]
fn preserves_indent_crlf_and_trailing_newline() {
    let original = "{\r\n    \"name\": \"x\"\r\n}\r\n";
    let manifest = ManifestValue::parse_json(original).unwrap();
    assert_eq!(stringify_manifest(&manifest, original).unwrap(), original);

    let tabs = "{\n\t\"name\": \"x\",\n\t\"dependencies\": {}\n}";
    let manifest2 = ManifestValue::parse_json(tabs).unwrap();
    assert_eq!(stringify_manifest(&manifest2, tabs).unwrap(), tabs);

    let compact = "{\"name\":\"x\"}";
    let manifest3 = ManifestValue::parse_json(compact).unwrap();
    assert_eq!(
        stringify_manifest(&manifest3, compact).unwrap(),
        "{\n  \"name\": \"x\"\n}"
    );
}

#[test]
fn normalizes_whole_floats_and_non_finite_floats() {
    let manifest = obj(vec![
        ("intFloat", ManifestValue::Float(42.0)),
        ("realFloat", ManifestValue::Float(1.5)),
        ("nan", ManifestValue::Float(f64::NAN)),
        ("inf", ManifestValue::Float(f64::INFINITY)),
    ]);
    let formatted = stringify_manifest(&manifest, "{}").unwrap();
    assert_eq!(
        formatted,
        "{\n  \"intFloat\": 42,\n  \"realFloat\": 1.5,\n  \"nan\": null,\n  \"inf\": null\n}"
    );
}

#[test]
fn deduplicates_keys_escapes_strings_and_formats_nested_arrays() {
    let manifest = obj(vec![
        ("first", s("old")),
        ("escaped", s("line1\n\"quote\"\\path\x07")),
        ("first", s("new")),
        (
            "list",
            ManifestValue::Array(vec![
                ManifestValue::Bool(true),
                ManifestValue::Bool(false),
                ManifestValue::Null,
                ManifestValue::Int(-7),
                ManifestValue::Float(-0.0),
                ManifestValue::Array(vec![]),
                obj(vec![]),
            ]),
        ),
    ]);
    let formatted = stringify_manifest(&manifest, "{\r\n    \"a\": 1\r\n}\r\n").unwrap();
    let expected = [
        "{",
        "    \"first\": \"new\",",
        "    \"escaped\": \"line1\\n\\\"quote\\\"\\\\path\\u0007\",",
        "    \"list\": [",
        "        true,",
        "        false,",
        "        null,",
        "        -7,",
        "        0,",
        "        [],",
        "        {}",
        "    ]",
        "}",
        "",
    ]
    .join("\r\n");
    assert_eq!(formatted, expected);
}

#[test]
fn propagates_parse_errors_without_panicking() {
    let err = ManifestValue::parse_json("{\"broken\": }").unwrap_err();
    assert!(matches!(err, ManifestError::Json(_)));
    assert!(err.to_string().contains("manifest JSON parse failed"));
    assert!(std::error::Error::source(&err).is_some());
}

#[test]
fn validates_package_names_and_specs() {
    assert!(normalize_changes(vec![("@scope/pkg".into(), Some("^1.0.0".into()))]).is_ok());
    assert!(normalize_changes(vec![("LegacyUpper".into(), Some("1.0.0".into()))]).is_ok());
    assert!(normalize_changes(vec![("a".into(), None)]).is_ok());

    assert!(normalize_changes(vec![("../a".into(), Some("1".into()))]).is_err());
    assert!(normalize_changes(vec![("a".into(), Some("".into()))]).is_err());
    assert!(normalize_changes(vec![("a".into(), Some("   ".into()))]).is_err());
    let too_long = "a".repeat(215);
    assert!(normalize_changes(vec![(too_long, Some("1".into()))]).is_err());
}

fn apply_changes_reference(manifest: &mut ManifestValue, changes: &[(String, Option<String>)]) {
    fn ref_get<'a>(entries: &'a [(String, ManifestValue)], key: &str) -> Option<&'a ManifestValue> {
        entries.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
    }
    let Some(root) = manifest.as_object_mut() else {
        return;
    };
    let mut sorted = [false; 3];
    for (i, field) in FIELDS.iter().enumerate() {
        if let Some(obj) = ref_get(root, field).and_then(ManifestValue::as_object) {
            sorted[i] = is_sorted(obj);
        }
    }
    for (name, spec) in changes {
        let Some(spec) = spec else {
            for field in FIELDS {
                if let Some(obj) = root
                    .iter_mut()
                    .rev()
                    .find(|(k, _)| k == field)
                    .and_then(|(_, v)| v.as_object_mut())
                {
                    obj.retain(|(k, _)| k != name);
                }
            }
            continue;
        };
        let mut targets: Vec<&str> = FIELDS
            .iter()
            .copied()
            .filter(|field| {
                ref_get(root, field)
                    .and_then(ManifestValue::as_object)
                    .is_some_and(|obj| obj.iter().any(|(k, _)| k == name))
            })
            .collect();
        if targets.is_empty() {
            if !ref_get(root, "dependencies").is_some_and(|v| v.as_object().is_some()) {
                obj_insert(
                    root,
                    "dependencies".to_string(),
                    ManifestValue::Object(Vec::new()),
                );
            }
            targets.push("dependencies");
        }
        for field in targets {
            if let Some(obj) = root
                .iter_mut()
                .rev()
                .find(|(k, _)| k == field)
                .and_then(|(_, v)| v.as_object_mut())
            {
                obj_insert(obj, name.clone(), ManifestValue::String(spec.clone()));
            }
        }
    }
    for (i, field) in FIELDS.iter().enumerate() {
        if !sorted[i] {
            continue;
        }
        if let Some(obj) = root
            .iter_mut()
            .rev()
            .find(|(k, _)| k == field)
            .and_then(|(_, v)| v.as_object_mut())
        {
            obj.sort_by(|(a, _), (b, _)| en_locale_cmp(a, b));
        }
    }
}

#[test]
fn stringify_deduplicates_keys_below_and_above_threshold() {
    for unique_count in [5usize, SMALL_OBJECT_DEDUP_THRESHOLD, 40] {
        let mut entries = Vec::new();
        for i in 0..unique_count {
            entries.push((format!("pkg-{i:03}"), s(&format!("1.{i}.0"))));
        }
        // Overwrite first, middle, and last keys with duplicate entries
        entries.push(("pkg-000".into(), s("9.0.0")));
        entries.push((format!("pkg-{:03}", unique_count / 2), s("9.mid.0")));
        entries.push((format!("pkg-{:03}", unique_count - 1), s("9.last.0")));
        // Overwrite first key a second time to verify last occurrence wins
        entries.push(("pkg-000".into(), s("10.0.0")));

        let manifest = ManifestValue::Object(entries);
        let out = stringify_manifest(&manifest, "{\n  \"a\": 1\n}\n").unwrap();
        let parsed = ManifestValue::parse_json(&out).unwrap();
        let parsed_entries = parsed.as_object().unwrap();

        assert_eq!(parsed_entries.len(), unique_count);
        assert_eq!(parsed_entries[0], ("pkg-000".into(), s("10.0.0")));
        assert_eq!(
            parsed_entries[unique_count / 2],
            (format!("pkg-{:03}", unique_count / 2), s("9.mid.0"))
        );
        assert_eq!(
            parsed_entries[unique_count - 1],
            (format!("pkg-{:03}", unique_count - 1), s("9.last.0"))
        );
    }
}

#[test]
fn apply_changes_duplicate_keys_below_and_above_threshold() {
    for padding in [0usize, 300] {
        let mut deps: Vec<(String, ManifestValue)> = vec![
            ("dup-update".into(), s("1.0.0")),
            ("dup-remove".into(), s("1.0.0")),
            ("keep".into(), s("1.0.0")),
            ("dup-update".into(), s("2.0.0")),
            ("dup-remove".into(), s("2.0.0")),
            ("dup-remove".into(), s("3.0.0")),
        ];
        for i in 0..padding {
            deps.push((format!("pad-{i:04}"), s("1.0.0")));
        }
        let base = obj(vec![
            ("name", s("test-pkg")),
            ("dependencies", ManifestValue::Object(deps)),
            (
                "devDependencies",
                obj(vec![
                    ("dup-remove", s("0.1.0")),
                    ("dup-remove", s("0.2.0")),
                    ("dev-only", s("1.0.0")),
                ]),
            ),
        ]);

        let changes = vec![
            ("dup-update".into(), Some("9.0.0".into())),
            ("dup-remove".into(), None),
            ("dup-readd".into(), Some("1.0.0".into())),
            ("dup-readd".into(), None),
            ("dup-readd".into(), Some("2.0.0".into())),
            ("dev-only".into(), Some("2.0.0".into())),
        ];

        let mut actual = base.clone();
        let mut expected = base;
        apply_changes(&mut actual, &changes);
        apply_changes_reference(&mut expected, &changes);
        assert_eq!(actual, expected, "mismatch for padding={padding}");

        let actual_deps = actual.get("dependencies").unwrap().as_object().unwrap();
        assert_eq!(actual_deps[0], ("dup-update".into(), s("9.0.0")));
        assert_eq!(actual_deps[2], ("dup-update".into(), s("2.0.0")));
        assert!(!actual_deps.iter().any(|(k, _)| k == "dup-remove"));
        assert_eq!(
            actual_deps.last().unwrap(),
            &("dup-readd".into(), s("2.0.0"))
        );
    }
}

#[test]
fn creates_missing_dependencies_and_preserves_peer_and_sort_state() {
    for change_count in [3usize, 300] {
        let mut manifest = obj(vec![
            ("name", s("no-deps")),
            (
                "devDependencies",
                obj(vec![("alpha", s("1")), ("zeta", s("1"))]),
            ),
            (
                "optionalDependencies",
                obj(vec![("z-opt", s("1")), ("a-opt", s("1"))]),
            ),
            ("peerDependencies", obj(vec![("peer-a", s("1"))])),
        ]);

        let mut changes = vec![
            ("zeta".into(), Some("2".into())),
            ("z-opt".into(), Some("2".into())),
            ("peer-a".into(), None),
        ];
        for i in 0..change_count {
            changes.push((format!("new-{i:04}"), Some("1.0.0".into())));
        }

        let mut expected = manifest.clone();
        apply_changes(&mut manifest, &changes);
        apply_changes_reference(&mut expected, &changes);
        assert_eq!(
            manifest, expected,
            "mismatch for change_count={change_count}"
        );

        // peerDependencies must remain untouched
        assert_eq!(
            manifest.get("peerDependencies"),
            Some(&obj(vec![("peer-a", s("1"))]))
        );
        // dependencies was created with all newly added packages in insertion order (unsorted)
        let deps = manifest.get("dependencies").unwrap().as_object().unwrap();
        assert_eq!(deps.len(), change_count);
        // optionalDependencies stays unsorted
        let opt_keys: Vec<&str> = manifest
            .get("optionalDependencies")
            .unwrap()
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, _)| k.as_str())
            .collect();
        assert_eq!(opt_keys, vec!["z-opt", "a-opt"]);
    }
}

#[test]
fn large_manifest_apply_changes_and_stringify_equivalence() {
    let mut deps = Vec::with_capacity(2000);
    for i in 0..1400 {
        deps.push((format!("pkg-{i:04}"), s("1.0.0")));
    }
    let mut dev_deps = Vec::with_capacity(400);
    for i in 0..400 {
        dev_deps.push((format!("dev-{i:04}"), s("1.0.0")));
    }
    // Unsorted optionalDependencies
    let mut opt_deps = Vec::with_capacity(200);
    for i in (0..200).rev() {
        opt_deps.push((format!("opt-{i:04}"), s("1.0.0")));
    }

    let base = obj(vec![
        ("name", s("large-monorepo")),
        ("dependencies", ManifestValue::Object(deps)),
        ("devDependencies", ManifestValue::Object(dev_deps)),
        ("optionalDependencies", ManifestValue::Object(opt_deps)),
        ("peerDependencies", obj(vec![("pkg-0000", s("^1.0.0"))])),
    ]);

    let mut changes = Vec::with_capacity(500);
    // 150 updates across all three sections
    for i in 0..100 {
        changes.push((format!("pkg-{:04}", i * 10), Some("2.0.0".into())));
    }
    for i in 0..30 {
        changes.push((format!("dev-{:04}", i * 10), Some("2.0.0".into())));
    }
    for i in 0..20 {
        changes.push((format!("opt-{:04}", i * 5), Some("2.0.0".into())));
    }
    // 150 removals
    for i in 0..100 {
        changes.push((format!("pkg-{:04}", i * 10 + 1), None));
    }
    for i in 0..50 {
        changes.push((format!("dev-{:04}", i * 5 + 1), None));
    }
    // 200 additions (including re-adding removed packages)
    for i in 0..200 {
        changes.push((format!("added-{i:04}"), Some("^3.0.0".into())));
    }

    let mut actual = base.clone();
    let mut expected = base;
    apply_changes(&mut actual, &changes);
    apply_changes_reference(&mut expected, &changes);
    assert_eq!(actual, expected);

    let actual_json = stringify_manifest(&actual, "{\n  \"name\": \"x\"\n}\n").unwrap();
    let expected_json = stringify_manifest(&expected, "{\n  \"name\": \"x\"\n}\n").unwrap();
    assert_eq!(actual_json, expected_json);
}

#[test]
fn dependency_section_index_matches_fields() {
    assert_eq!(DependencySection::Dependencies.index(), 0);
    assert_eq!(DependencySection::DevDependencies.index(), 1);
    assert_eq!(DependencySection::OptionalDependencies.index(), 2);
    for section in [
        DependencySection::Dependencies,
        DependencySection::DevDependencies,
        DependencySection::OptionalDependencies,
    ] {
        assert_eq!(section.field_name(), FIELDS[section.index()]);
    }
    assert_eq!(
        DependencySection::default(),
        DependencySection::Dependencies
    );
}

#[test]
fn apply_sectioned_changes_creates_missing_sections_and_preserves_sorting() {
    for pad in [0usize, 300] {
        let mut deps = vec![("alpha".into(), s("1.0.0")), ("zeta".into(), s("1.0.0"))];
        for i in 0..pad {
            deps.push((format!("m-{i:04}"), s("1.0.0")));
        }
        deps.sort_by(|(a, _), (b, _)| en_locale_cmp(a, b));

        let mut manifest = obj(vec![
            ("name", s("demo")),
            ("dependencies", ManifestValue::Object(deps)),
            ("peerDependencies", obj(vec![("react", s("^18.0.0"))])),
        ]);

        let mut changes = vec![
            DependencyChange::add("beta", "^2.0.0", DependencySection::Dependencies),
            DependencyChange::add("vitest", "^3.0.0", DependencySection::DevDependencies),
            DependencyChange::add(
                "fsevents",
                "^2.3.0",
                DependencySection::OptionalDependencies,
            ),
            DependencyChange::remove("zeta"),
            DependencyChange::remove("react"),
        ];
        if pad > 0 {
            for i in 0..10 {
                changes.push(DependencyChange::add(
                    format!("dev-tool-{i:02}"),
                    "^1.0.0",
                    DependencySection::DevDependencies,
                ));
            }
        }

        apply_sectioned_changes(&mut manifest, &changes);

        // Sorted dependencies stays sorted and zeta was removed
        let dep_entries = manifest.get("dependencies").unwrap().as_object().unwrap();
        assert!(is_sorted(dep_entries));
        assert!(
            dep_entries
                .iter()
                .any(|(k, v)| k == "beta" && v == &s("^2.0.0"))
        );
        assert!(!dep_entries.iter().any(|(k, _)| k == "zeta"));

        // devDependencies and optionalDependencies created on demand
        let dev_entries = manifest
            .get("devDependencies")
            .unwrap()
            .as_object()
            .unwrap();
        assert!(
            dev_entries
                .iter()
                .any(|(k, v)| k == "vitest" && v == &s("^3.0.0"))
        );

        let opt_entries = manifest
            .get("optionalDependencies")
            .unwrap()
            .as_object()
            .unwrap();
        assert_eq!(opt_entries, &[("fsevents".into(), s("^2.3.0"))]);

        // peerDependencies untouched
        assert_eq!(
            manifest.get("peerDependencies"),
            Some(&obj(vec![("react", s("^18.0.0"))]))
        );
    }
}

#[test]
fn apply_changes_with_default_section_targets_requested_section_for_new_packages() {
    let mut manifest = obj(vec![
        ("name", s("demo")),
        ("dependencies", obj(vec![("existing", s("1.0.0"))])),
    ]);
    apply_changes_with_default_section(
        &mut manifest,
        &[
            ("existing".into(), Some("1.1.0".into())),
            ("new-dev".into(), Some("^2.0.0".into())),
        ],
        DependencySection::DevDependencies,
    );
    assert_eq!(
        manifest.get("dependencies"),
        Some(&obj(vec![("existing", s("1.1.0"))]))
    );
    assert_eq!(
        manifest.get("devDependencies"),
        Some(&obj(vec![("new-dev", s("^2.0.0"))]))
    );
}

#[test]
fn validates_sectioned_changes() {
    assert!(
        normalize_sectioned_changes(vec![
            DependencyChange::add("@scope/pkg", "^1.0.0", DependencySection::DevDependencies),
            DependencyChange::remove("old"),
        ])
        .is_ok()
    );
    assert!(
        normalize_sectioned_changes(vec![DependencyChange::add(
            "../bad",
            "1.0.0",
            DependencySection::Dependencies
        )])
        .is_err()
    );
    assert!(
        normalize_sectioned_changes(vec![DependencyChange::add(
            "ok",
            "   ",
            DependencySection::OptionalDependencies
        )])
        .is_err()
    );
}

#[test]
fn parses_manifest_values_preserves_order_and_rejects_malformed_json() {
    let parsed = ManifestValue::parse_json(
        r#"{"b": 1, "a": [true, false, null, -42, 1.5, "ok\n"], "b": 2}"#,
    )
    .unwrap();
    assert_eq!(
        parsed,
        ManifestValue::Object(vec![
            ("b".into(), ManifestValue::Int(2)),
            (
                "a".into(),
                ManifestValue::Array(vec![
                    ManifestValue::Bool(true),
                    ManifestValue::Bool(false),
                    ManifestValue::Null,
                    ManifestValue::Int(-42),
                    ManifestValue::Float(1.5),
                    ManifestValue::String("ok\n".into()),
                ])
            ),
        ])
    );

    assert!(ManifestValue::parse_json("").is_err());
    assert!(ManifestValue::parse_json("[1,]").is_err());
    assert!(ManifestValue::parse_json(r#"{"a":1,}"#).is_err());
    assert!(ManifestValue::parse_json("01").is_err());
    assert!(ManifestValue::parse_json("1.").is_err());
    assert!(ManifestValue::parse_json("1e").is_err());
    assert!(ManifestValue::parse_json("true false").is_err());

    let escaped = stringify_manifest(
        &ManifestValue::String("a\"b\\c\x08\x0c\n\r\t\x00\x1f😀".into()),
        "{}",
    )
    .unwrap();
    assert_eq!(escaped, r#""a\"b\\c\b\f\n\r\t\u0000\u001f😀""#);
}
