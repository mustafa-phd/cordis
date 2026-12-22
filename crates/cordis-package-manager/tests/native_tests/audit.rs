use cordis_package_manager::audit::*;
use cordis_package_manager::{AgentKind, AuditScope, AuditSeverity};

#[test]
fn parses_npm_v7_audit_json_and_sorts_deterministically() {
    let json = r#"{
      "auditReportVersion": 2,
      "vulnerabilities": {
        "zeta": {
          "name": "zeta",
          "severity": "low",
          "via": [
            {
              "source": 1001,
              "name": "zeta",
              "title": "Low issue in zeta",
              "url": "https://github.com/advisories/GHSA-1111",
              "severity": "low",
              "range": "<1.0.1"
            }
          ],
          "nodes": ["node_modules/zeta"],
          "fixAvailable": false
        },
        "alpha": {
          "name": "alpha",
          "severity": "critical",
          "via": [
            {
              "source": 2002,
              "name": "alpha",
              "title": "RCE in alpha",
              "url": "https://github.com/advisories/GHSA-2222",
              "severity": "critical",
              "range": "<2.0.0"
            }
          ],
          "nodes": ["node_modules/alpha"],
          "fixAvailable": { "name": "alpha", "version": "2.0.0", "isSemVerMajor": true }
        },
        "wrapper": {
          "name": "wrapper",
          "severity": "critical",
          "via": ["alpha"],
          "nodes": ["node_modules/wrapper"],
          "fixAvailable": true
        }
      }
    }"#;

    let report = parse_audit_output(AgentKind::Npm, json, 1, AuditScope::All, None).unwrap();
    assert!(report.threshold_exceeded);
    assert_eq!(report.summary.critical, 1);
    assert_eq!(report.summary.low, 1);
    assert_eq!(report.summary.total, 2);
    assert_eq!(report.advisories.len(), 2);
    assert_eq!(report.advisories[0].package, "alpha");
    assert_eq!(report.advisories[0].severity, AuditSeverity::Critical);
    assert!(report.advisories[0].fix_available);
    assert_eq!(report.advisories[1].package, "zeta");
    assert_eq!(report.advisories[1].severity, AuditSeverity::Low);
    assert!(!report.advisories[1].fix_available);

    // Apply min_severity filtering in Rust
    let filtered = parse_audit_output(
        AgentKind::Npm,
        json,
        1,
        AuditScope::Prod,
        Some(AuditSeverity::High),
    )
    .unwrap();
    assert!(filtered.threshold_exceeded);
    assert_eq!(filtered.scope, AuditScope::Prod);
    assert_eq!(filtered.min_severity, Some(AuditSeverity::High));
    assert_eq!(filtered.advisories.len(), 1);
    assert_eq!(filtered.advisories[0].package, "alpha");
    assert_eq!(filtered.summary.total, 1);
    assert_eq!(filtered.summary.critical, 1);
}

#[test]
fn parses_pnpm_audit_json_fixture() {
    let json = r#"{
      "advisories": {
        "1096468": {
          "id": 1096468,
          "github_advisory_id": "GHSA-jf85-cpcp-j695",
          "module_name": "lodash",
          "title": "Prototype Pollution in lodash",
          "severity": "high",
          "url": "https://github.com/advisories/GHSA-jf85-cpcp-j695",
          "vulnerable_versions": "<4.17.21",
          "patched_versions": ">=4.17.21",
          "cves": ["CVE-2020-8203"],
          "findings": [
            { "version": "4.17.20", "paths": [".>lodash", "app>lodash"] }
          ]
        },
        "1096469": {
          "id": 1096469,
          "module_name": "braces",
          "title": "Uncontrolled resource consumption",
          "severity": "high",
          "url": "https://github.com/advisories/GHSA-grv7-fg5c-xmjg",
          "vulnerable_versions": "<3.0.3",
          "patched_versions": "<0.0.0",
          "cves": [],
          "findings": []
        }
      },
      "metadata": {
        "vulnerabilities": { "info": 0, "low": 0, "moderate": 0, "high": 2, "critical": 0 }
      }
    }"#;

    let report = parse_audit_output(AgentKind::Pnpm, json, 1, AuditScope::All, None).unwrap();
    assert_eq!(report.advisories.len(), 2);
    // Same severity -> sorted alphabetically by package name
    assert_eq!(report.advisories[0].package, "braces");
    assert!(!report.advisories[0].fix_available);
    assert_eq!(report.advisories[1].package, "lodash");
    assert!(report.advisories[1].fix_available);
    assert_eq!(
        report.advisories[1].id.as_deref(),
        Some("GHSA-jf85-cpcp-j695")
    );
    assert_eq!(report.advisories[1].cves, vec!["CVE-2020-8203"]);
    assert_eq!(report.advisories[1].paths, vec![".>lodash", "app>lodash"]);
    assert_eq!(report.summary.high, 2);
    assert_eq!(report.summary.total, 2);
}

#[test]
fn parses_yarn_classic_audit_ndjson_and_merges_duplicate_resolutions() {
    let ndjson = concat!(
        "{\"type\":\"auditAdvisory\",\"data\":{\"resolution\":{\"id\":1096468,\"path\":\"app>lodash\"},\"advisory\":{\"id\":1096468,\"github_advisory_id\":\"GHSA-jf85-cpcp-j695\",\"module_name\":\"lodash\",\"title\":\"Prototype Pollution\",\"severity\":\"high\",\"url\":\"https://github.com/advisories/GHSA-jf85-cpcp-j695\",\"vulnerable_versions\":\"<4.17.21\",\"patched_versions\":\">=4.17.21\",\"cves\":[\"CVE-2020-8203\"],\"findings\":[]}}}\n",
        "{\"type\":\"auditAdvisory\",\"data\":{\"resolution\":{\"id\":1096468,\"path\":\"cli>lodash\"},\"advisory\":{\"id\":1096468,\"github_advisory_id\":\"GHSA-jf85-cpcp-j695\",\"module_name\":\"lodash\",\"title\":\"Prototype Pollution\",\"severity\":\"high\",\"url\":\"https://github.com/advisories/GHSA-jf85-cpcp-j695\",\"vulnerable_versions\":\"<4.17.21\",\"patched_versions\":\">=4.17.21\",\"cves\":[\"CVE-2020-8203\"],\"findings\":[]}}}\n",
        "{\"type\":\"auditSummary\",\"data\":{\"vulnerabilities\":{\"info\":0,\"low\":0,\"moderate\":0,\"high\":1,\"critical\":0}}}\n"
    );

    let report =
        parse_audit_output(AgentKind::YarnClassic, ndjson, 8, AuditScope::All, None).unwrap();
    assert!(report.threshold_exceeded);
    assert_eq!(report.advisories.len(), 1);
    assert_eq!(report.advisories[0].paths, vec!["app>lodash", "cli>lodash"]);
    assert_eq!(report.summary.high, 1);
    assert_eq!(report.summary.total, 1);
}

#[test]
fn parses_yarn_berry_audit_json_fixture() {
    let json = r#"{
      "advisories": {
        "500": {
          "id": 500,
          "module_name": "semver",
          "title": "Regular Expression Denial of Service",
          "severity": "moderate",
          "url": "https://github.com/advisories/GHSA-c2qf-rxjj-qqgw",
          "vulnerable_versions": ">=7.0.0 <7.5.2",
          "patched_versions": ">=7.5.2",
          "cves": ["CVE-2022-25883"],
          "findings": [
            { "version": "7.3.8", "paths": ["demo@workspace:.>semver@npm:7.3.8"] }
          ]
        }
      }
    }"#;

    let report = parse_audit_output(
        AgentKind::YarnBerry,
        json,
        1,
        AuditScope::Prod,
        Some(AuditSeverity::Moderate),
    )
    .unwrap();
    assert!(report.threshold_exceeded);
    assert_eq!(report.advisories.len(), 1);
    assert_eq!(report.advisories[0].package, "semver");
    assert_eq!(report.advisories[0].severity, AuditSeverity::Moderate);
    assert_eq!(report.summary.moderate, 1);
    assert_eq!(report.summary.total, 1);

    // Above threshold yields empty report with threshold_exceeded = false
    let none_above = parse_audit_output(
        AgentKind::YarnBerry,
        json,
        1,
        AuditScope::Prod,
        Some(AuditSeverity::Critical),
    )
    .unwrap();
    assert!(!none_above.threshold_exceeded);
    assert!(none_above.advisories.is_empty());
    assert_eq!(none_above.summary.total, 0);
}

#[test]
fn handles_clean_empty_outputs_and_rejects_malformed_or_error_json() {
    for kind in [
        AgentKind::Npm,
        AgentKind::Pnpm,
        AgentKind::YarnClassic,
        AgentKind::YarnBerry,
    ] {
        let empty = parse_audit_output(kind, "", 0, AuditScope::All, None).unwrap();
        assert!(!empty.threshold_exceeded);
        assert!(empty.advisories.is_empty());
        assert_eq!(empty.summary.total, 0);

        // Empty stdout on non-zero exit is an error
        assert!(parse_audit_output(kind, "", 1, AuditScope::All, None).is_err());

        // Malformed JSON is an error
        assert!(parse_audit_output(kind, "{broken", 1, AuditScope::All, None).is_err());
    }

    // Clean empty objects
    assert!(
        parse_audit_output(
            AgentKind::Npm,
            r#"{"vulnerabilities":{}}"#,
            0,
            AuditScope::All,
            None
        )
        .unwrap()
        .advisories
        .is_empty()
    );
    assert!(
        parse_audit_output(
            AgentKind::Pnpm,
            r#"{"advisories":{}}"#,
            0,
            AuditScope::All,
            None
        )
        .unwrap()
        .advisories
        .is_empty()
    );
    assert!(
        parse_audit_output(AgentKind::YarnBerry, "{}", 0, AuditScope::All, None)
            .unwrap()
            .advisories
            .is_empty()
    );

    // Structured error payloads
    let npm_err = parse_audit_output(
        AgentKind::Npm,
        r#"{"error":{"code":"ENOLOCK","summary":"audit requires a lockfile"}}"#,
        1,
        AuditScope::All,
        None,
    )
    .unwrap_err();
    assert!(npm_err.to_string().contains("ENOLOCK"));

    let yc_err = parse_audit_output(
        AgentKind::YarnClassic,
        "{\"type\":\"error\",\"data\":\"network unreachable\"}\n",
        1,
        AuditScope::All,
        None,
    )
    .unwrap_err();
    assert!(yc_err.to_string().contains("network unreachable"));
}
