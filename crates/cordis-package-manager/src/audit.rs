//! Linear-time `sonic-rs` parsers for `npm`, `pnpm`, `yarn-classic`, and `yarn-berry`
//! vulnerability audit JSON / NDJSON output without `regex`.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fmt;

use serde::Deserialize;

use crate::agent::AgentKind;
use crate::wire::{AuditAdvisory, AuditReport, AuditScope, AuditSeverity, AuditSummary};

/// Error returned when parsing `audit` CLI stdout fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditParseError {
    pub message: String,
}

impl AuditParseError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for AuditParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AuditParseError {}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum StringOrInt {
    String(String),
    Int(i64),
    Uint(u64),
}

impl StringOrInt {
    fn into_non_empty_string(self) -> Option<String> {
        match self {
            Self::String(s) if !s.is_empty() => Some(s),
            Self::String(_) => None,
            Self::Int(n) => Some(n.to_string()),
            Self::Uint(n) => Some(n.to_string()),
        }
    }
}

#[derive(Debug, Deserialize)]
struct AuditCliError {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

impl AuditCliError {
    fn describe(&self, prefix: &str) -> String {
        let code = self.code.as_deref().filter(|s| !s.is_empty());
        let detail = self
            .summary
            .as_deref()
            .or(self.message.as_deref())
            .filter(|s| !s.is_empty());
        match (code, detail) {
            (Some(c), Some(d)) => format!("{prefix} audit error ({c}): {d}"),
            (Some(c), None) => format!("{prefix} audit error ({c})"),
            (None, Some(d)) => format!("{prefix} audit error: {d}"),
            (None, None) => format!("{prefix} audit returned an error object"),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum NpmFixAvailable {
    Bool(bool),
    #[allow(dead_code)]
    Object(serde::de::IgnoredAny),
}

impl NpmFixAvailable {
    fn is_available(&self) -> bool {
        match self {
            Self::Bool(b) => *b,
            Self::Object(_) => true,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum NpmViaEntry {
    #[allow(dead_code)]
    Package(String),
    Advisory(Box<NpmViaAdvisory>),
}

#[derive(Debug, Deserialize)]
struct NpmViaAdvisory {
    #[serde(default)]
    source: Option<StringOrInt>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    range: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NpmVulnerability {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    via: Vec<NpmViaEntry>,
    #[serde(default)]
    range: Option<String>,
    #[serde(default)]
    nodes: Vec<String>,
    #[serde(default, rename = "fixAvailable")]
    fix_available: Option<NpmFixAvailable>,
}

#[derive(Debug, Deserialize)]
struct NpmAuditPayload {
    #[serde(default)]
    vulnerabilities: Option<BTreeMap<String, NpmVulnerability>>,
    #[serde(default)]
    error: Option<AuditCliError>,
}

#[derive(Debug, Deserialize)]
struct AdvisoryFinding {
    #[serde(default)]
    paths: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ClassicAdvisory {
    #[serde(default)]
    id: Option<StringOrInt>,
    #[serde(default)]
    github_advisory_id: Option<String>,
    #[serde(default)]
    module_name: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    vulnerable_versions: Option<String>,
    #[serde(default)]
    patched_versions: Option<String>,
    #[serde(default)]
    cves: Vec<String>,
    #[serde(default)]
    findings: Vec<AdvisoryFinding>,
}

#[derive(Debug, Deserialize)]
struct AdvisoriesMapPayload {
    #[serde(default)]
    advisories: Option<BTreeMap<String, ClassicAdvisory>>,
    #[serde(default)]
    error: Option<AuditCliError>,
}

#[derive(Debug, Deserialize)]
struct YarnClassicLine {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    data: Option<sonic_rs::Value>,
}

#[derive(Debug, Deserialize)]
struct YarnClassicResolution {
    #[serde(default)]
    path: Option<String>,
}

#[derive(Debug, Deserialize)]
struct YarnClassicAdvisoryData {
    #[serde(default)]
    resolution: Option<YarnClassicResolution>,
    advisory: ClassicAdvisory,
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else if trimmed.len() == s.len() {
            Some(s)
        } else {
            Some(trimmed.to_owned())
        }
    })
}

fn parse_severity(raw: Option<&str>, fallback: AuditSeverity) -> AuditSeverity {
    raw.and_then(AuditSeverity::parse).unwrap_or(fallback)
}

fn has_patch(patched_versions: Option<&str>) -> bool {
    patched_versions.is_some_and(|v| {
        let t = v.trim();
        !t.is_empty() && t != "<0.0.0"
    })
}

fn classic_to_advisory(
    map_key: Option<String>,
    adv: ClassicAdvisory,
    extra_path: Option<String>,
) -> AuditAdvisory {
    let id = non_empty(adv.github_advisory_id)
        .or_else(|| adv.id.and_then(StringOrInt::into_non_empty_string))
        .or_else(|| non_empty(map_key));
    let package = non_empty(adv.module_name).unwrap_or_default();
    let severity = parse_severity(adv.severity.as_deref(), AuditSeverity::Info);
    let title = non_empty(adv.title).unwrap_or_else(|| format!("Vulnerability in {package}"));
    let url = non_empty(adv.url);
    let vulnerable_versions = non_empty(adv.vulnerable_versions);
    let patched_versions = non_empty(adv.patched_versions);
    let fix_available = has_patch(patched_versions.as_deref());

    let mut cves: Vec<String> = adv
        .cves
        .into_iter()
        .filter_map(|c| non_empty(Some(c)))
        .collect();
    cves.sort();
    cves.dedup();

    let mut paths = Vec::new();
    for finding in adv.findings {
        for p in finding.paths {
            if let Some(clean) = non_empty(Some(p)) {
                paths.push(clean);
            }
        }
    }
    if let Some(p) = non_empty(extra_path) {
        paths.push(p);
    }
    paths.sort();
    paths.dedup();

    AuditAdvisory {
        id,
        package,
        severity,
        title,
        url,
        vulnerable_versions,
        patched_versions,
        fix_available,
        cves,
        paths,
    }
}

fn parse_npm_json(stdout: &str, exit_code: i32) -> Result<Vec<AuditAdvisory>, AuditParseError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        if exit_code == 0 {
            return Ok(Vec::new());
        }
        return Err(AuditParseError::new(
            "npm audit exited non-zero and produced empty stdout",
        ));
    }

    let payload: NpmAuditPayload = sonic_rs::from_str(trimmed)
        .map_err(|err| AuditParseError::new(format!("failed to parse npm audit JSON: {err}")))?;

    if let Some(err) = payload.error {
        return Err(AuditParseError::new(err.describe("npm")));
    }

    let Some(vulnerabilities) = payload.vulnerabilities else {
        if exit_code == 0 {
            return Ok(Vec::new());
        }
        return Err(AuditParseError::new(
            "npm audit JSON is missing \"vulnerabilities\" field",
        ));
    };

    let mut advisories = Vec::with_capacity(vulnerabilities.len());
    for (key, vuln) in vulnerabilities {
        let pkg_name = non_empty(vuln.name).unwrap_or(key);
        let parent_severity = parse_severity(vuln.severity.as_deref(), AuditSeverity::Info);
        let parent_range = non_empty(vuln.range);
        let fix_available = vuln
            .fix_available
            .as_ref()
            .is_some_and(NpmFixAvailable::is_available);

        let mut base_paths: Vec<String> = vuln
            .nodes
            .into_iter()
            .filter_map(|p| non_empty(Some(p)))
            .collect();
        base_paths.sort();
        base_paths.dedup();

        let mut had_advisory_object = false;
        let had_via_entries = !vuln.via.is_empty();

        for via in vuln.via {
            if let NpmViaEntry::Advisory(adv) = via {
                had_advisory_object = true;
                let id = adv.source.and_then(StringOrInt::into_non_empty_string);
                let package = non_empty(adv.name).unwrap_or_else(|| pkg_name.clone());
                let severity = parse_severity(adv.severity.as_deref(), parent_severity);
                let title =
                    non_empty(adv.title).unwrap_or_else(|| format!("Vulnerability in {package}"));
                let url = non_empty(adv.url);
                let vulnerable_versions = non_empty(adv.range).or_else(|| parent_range.clone());

                advisories.push(AuditAdvisory {
                    id,
                    package,
                    severity,
                    title,
                    url,
                    vulnerable_versions,
                    patched_versions: None,
                    fix_available,
                    cves: Vec::new(),
                    paths: base_paths.clone(),
                });
            }
        }

        // If `via` was empty (not merely transitive package strings), emit a fallback entry.
        if !had_advisory_object && !had_via_entries {
            advisories.push(AuditAdvisory {
                id: None,
                package: pkg_name.clone(),
                severity: parent_severity,
                title: format!("Vulnerability in {pkg_name}"),
                url: None,
                vulnerable_versions: parent_range,
                patched_versions: None,
                fix_available,
                cves: Vec::new(),
                paths: base_paths,
            });
        }
    }

    Ok(advisories)
}

fn parse_advisories_map_json(
    stdout: &str,
    exit_code: i32,
    agent_label: &str,
) -> Result<Vec<AuditAdvisory>, AuditParseError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        if exit_code == 0 {
            return Ok(Vec::new());
        }
        return Err(AuditParseError::new(format!(
            "{agent_label} audit exited non-zero and produced empty stdout"
        )));
    }

    let payload: AdvisoriesMapPayload = sonic_rs::from_str(trimmed).map_err(|err| {
        AuditParseError::new(format!("failed to parse {agent_label} audit JSON: {err}"))
    })?;

    if let Some(err) = payload.error {
        return Err(AuditParseError::new(err.describe(agent_label)));
    }

    let Some(advisories_map) = payload.advisories else {
        if exit_code == 0 {
            return Ok(Vec::new());
        }
        return Err(AuditParseError::new(format!(
            "{agent_label} audit JSON is missing \"advisories\" field"
        )));
    };

    let mut advisories = Vec::with_capacity(advisories_map.len());
    for (key, adv) in advisories_map {
        advisories.push(classic_to_advisory(Some(key), adv, None));
    }
    Ok(advisories)
}

fn parse_yarn_classic_ndjson(
    stdout: &str,
    exit_code: i32,
) -> Result<Vec<AuditAdvisory>, AuditParseError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        if exit_code == 0 {
            return Ok(Vec::new());
        }
        return Err(AuditParseError::new(
            "yarn audit exited non-zero and produced empty stdout",
        ));
    }

    let mut by_key: BTreeMap<(Option<String>, String, String), AuditAdvisory> = BTreeMap::new();
    let mut parsed_any_line = false;

    for raw_line in trimmed.split('\n') {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let parsed: YarnClassicLine = sonic_rs::from_str(line).map_err(|err| {
            AuditParseError::new(format!("failed to parse yarn audit NDJSON line: {err}"))
        })?;
        parsed_any_line = true;

        if parsed.kind == "error" {
            let detail = parsed
                .data
                .as_ref()
                .map(|v| v.to_string())
                .unwrap_or_else(|| "unknown yarn audit error".to_owned());
            return Err(AuditParseError::new(format!("yarn audit error: {detail}")));
        }

        if parsed.kind != "auditAdvisory" {
            continue;
        }

        let Some(data_val) = parsed.data else {
            return Err(AuditParseError::new(
                "yarn audit auditAdvisory line is missing \"data\" field",
            ));
        };
        let entry: YarnClassicAdvisoryData = sonic_rs::from_value(&data_val).map_err(|err| {
            AuditParseError::new(format!("failed to parse yarn auditAdvisory data: {err}"))
        })?;

        let extra_path = entry.resolution.and_then(|r| r.path);
        let advisory = classic_to_advisory(None, entry.advisory, extra_path);
        let key = (
            advisory.id.clone(),
            advisory.package.clone(),
            advisory.title.clone(),
        );

        match by_key.get_mut(&key) {
            Some(existing) => {
                existing.paths.extend(advisory.paths);
                existing.paths.sort();
                existing.paths.dedup();
                existing.cves.extend(advisory.cves);
                existing.cves.sort();
                existing.cves.dedup();
            }
            None => {
                by_key.insert(key, advisory);
            }
        }
    }

    if !parsed_any_line && exit_code != 0 {
        return Err(AuditParseError::new(
            "yarn audit exited non-zero and produced no valid NDJSON lines",
        ));
    }

    Ok(by_key.into_values().collect())
}

fn normalize_report(
    mut advisories: Vec<AuditAdvisory>,
    scope: AuditScope,
    min_severity: Option<AuditSeverity>,
) -> AuditReport {
    if let Some(threshold) = min_severity {
        advisories.retain(|a| a.severity >= threshold);
    }

    advisories.sort_by(|a, b| {
        Reverse(a.severity)
            .cmp(&Reverse(b.severity))
            .then_with(|| a.package.cmp(&b.package))
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.title.cmp(&b.title))
            .then_with(|| a.url.cmp(&b.url))
            .then_with(|| a.vulnerable_versions.cmp(&b.vulnerable_versions))
            .then_with(|| a.patched_versions.cmp(&b.patched_versions))
    });
    advisories.dedup();

    let mut summary = AuditSummary::default();
    for advisory in &advisories {
        summary.record(advisory.severity);
    }

    let threshold_exceeded = !advisories.is_empty();
    AuditReport {
        advisories,
        summary,
        scope,
        min_severity,
        threshold_exceeded,
    }
}

/// Parse `audit` CLI stdout for `kind` into a deterministically sorted [`AuditReport`],
/// applying `min_severity` filtering in Rust and computing severity counts in a single pass.
pub fn parse_audit_output(
    kind: AgentKind,
    stdout: &str,
    exit_code: i32,
    scope: AuditScope,
    min_severity: Option<AuditSeverity>,
) -> Result<AuditReport, AuditParseError> {
    let advisories = match kind {
        AgentKind::Npm => parse_npm_json(stdout, exit_code)?,
        AgentKind::Pnpm => parse_advisories_map_json(stdout, exit_code, "pnpm")?,
        AgentKind::YarnClassic => parse_yarn_classic_ndjson(stdout, exit_code)?,
        AgentKind::YarnBerry => parse_advisories_map_json(stdout, exit_code, "yarn-berry")?,
    };
    Ok(normalize_report(advisories, scope, min_severity))
}
