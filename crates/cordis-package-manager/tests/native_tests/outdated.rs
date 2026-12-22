use cordis_package_manager::outdated::*;
use cordis_package_manager::{AgentKind, OutdatedEntry};

#[test]
fn parses_npm_outdated_json_including_workspace_arrays() {
    let json = r#"{
      "zeta": {
        "current": "1.0.0",
        "wanted": "1.2.0",
        "latest": "2.0.0",
        "type": "dependencies"
      },
      "alpha": [
        {
          "current": "0.9.0",
          "wanted": "0.9.5",
          "latest": "1.0.0",
          "type": "devDependencies"
        }
      ]
    }"#;

    let entries = parse_outdated_output(AgentKind::Npm, json, 1).unwrap();
    assert_eq!(
        entries,
        vec![
            OutdatedEntry {
                name: "alpha".into(),
                current: Some("0.9.0".into()),
                wanted: Some("0.9.5".into()),
                latest: Some("1.0.0".into()),
                dependency_type: Some("devDependencies".into()),
            },
            OutdatedEntry {
                name: "zeta".into(),
                current: Some("1.0.0".into()),
                wanted: Some("1.2.0".into()),
                latest: Some("2.0.0".into()),
                dependency_type: Some("dependencies".into()),
            },
        ]
    );
}

#[test]
fn parses_pnpm_outdated_json_and_empty_up_to_date_output() {
    let json = r#"{
      "@scope/pkg": {
        "current": "2.0.0",
        "wanted": "2.1.0",
        "latest": "3.0.0",
        "isDeprecated": false,
        "dependencyType": "optionalDependencies"
      }
    }"#;
    let entries = parse_outdated_output(AgentKind::Pnpm, json, 1).unwrap();
    assert_eq!(
        entries,
        vec![OutdatedEntry {
            name: "@scope/pkg".into(),
            current: Some("2.0.0".into()),
            wanted: Some("2.1.0".into()),
            latest: Some("3.0.0".into()),
            dependency_type: Some("optionalDependencies".into()),
        }]
    );

    assert!(
        parse_outdated_output(AgentKind::Pnpm, "", 0)
            .unwrap()
            .is_empty()
    );
    assert!(
        parse_outdated_output(AgentKind::Pnpm, "{}", 0)
            .unwrap()
            .is_empty()
    );
    assert!(parse_outdated_output(AgentKind::Pnpm, "", 1).is_err());
}

#[test]
fn parses_yarn_classic_outdated_ndjson() {
    let ndjson = concat!(
        "{\"type\":\"info\",\"data\":\"Color legend\"}\n",
        "{\"type\":\"table\",\"data\":{\"head\":[\"Package\",\"Current\",\"Wanted\",\"Latest\",\"Package Type\",\"URL\"],\"body\":[[\"lodash\",\"4.17.20\",\"4.17.21\",\"4.17.21\",\"dependencies\",\"https://lodash.com/\"],[\"chalk\",\"4.1.0\",\"4.1.2\",\"5.3.0\",\"devDependencies\",\"https://example.com\"]]}}\n"
    );
    let entries = parse_outdated_output(AgentKind::YarnClassic, ndjson, 1).unwrap();
    assert_eq!(
        entries,
        vec![
            OutdatedEntry {
                name: "chalk".into(),
                current: Some("4.1.0".into()),
                wanted: Some("4.1.2".into()),
                latest: Some("5.3.0".into()),
                dependency_type: Some("devDependencies".into()),
            },
            OutdatedEntry {
                name: "lodash".into(),
                current: Some("4.17.20".into()),
                wanted: Some("4.17.21".into()),
                latest: Some("4.17.21".into()),
                dependency_type: Some("dependencies".into()),
            },
        ]
    );

    assert!(
        parse_outdated_output(AgentKind::YarnClassic, "", 0)
            .unwrap()
            .is_empty()
    );
    assert!(parse_outdated_output(AgentKind::YarnClassic, "", 1).is_err());
    assert!(parse_outdated_output(AgentKind::YarnClassic, "{not-json", 1).is_err());
}

#[test]
fn rejects_malformed_json_and_yarn_berry() {
    assert!(parse_outdated_output(AgentKind::Npm, "{broken", 1).is_err());
    assert!(parse_outdated_output(AgentKind::YarnBerry, "{}", 0).is_err());
}
