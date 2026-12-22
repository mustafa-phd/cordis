//! Native `sonic-rs` parsers for `npm`, `pnpm`, and `yarn-classic` `outdated` JSON / NDJSON output.

use std::collections::BTreeMap;
use std::fmt;

use serde::Deserialize;

use crate::agent::AgentKind;
use crate::wire::OutdatedEntry;

/// Error returned when parsing `outdated` CLI stdout fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutdatedParseError {
    pub message: String,
}

impl OutdatedParseError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for OutdatedParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for OutdatedParseError {}

#[derive(Debug, Deserialize)]
struct MapOutdatedRecord {
    #[serde(default)]
    current: Option<String>,
    #[serde(default)]
    wanted: Option<String>,
    #[serde(default)]
    latest: Option<String>,
    #[serde(default, rename = "type")]
    npm_type: Option<String>,
    #[serde(default, rename = "dependencyType")]
    pnpm_type: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum MapOutdatedValue {
    Single(MapOutdatedRecord),
    Many(Vec<MapOutdatedRecord>),
}

#[derive(Debug, Deserialize)]
struct YarnClassicLine {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    data: Option<sonic_rs::Value>,
}

#[derive(Debug, Deserialize)]
struct YarnClassicTable {
    #[serde(default)]
    head: Vec<String>,
    #[serde(default)]
    body: Vec<Vec<String>>,
}

fn non_empty(s: Option<String>) -> Option<String> {
    s.filter(|v| !v.is_empty())
}

fn parse_npm_or_pnpm_json(
    stdout: &str,
    exit_code: i32,
) -> Result<Vec<OutdatedEntry>, OutdatedParseError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        if exit_code == 0 {
            return Ok(Vec::new());
        }
        return Err(OutdatedParseError::new(
            "outdated command exited with code 1 and produced empty stdout",
        ));
    }

    let map: BTreeMap<String, MapOutdatedValue> = sonic_rs::from_str(trimmed).map_err(|err| {
        OutdatedParseError::new(format!("failed to parse outdated JSON output: {err}"))
    })?;

    let mut entries = Vec::with_capacity(map.len());
    for (name, val) in map {
        let records = match val {
            MapOutdatedValue::Single(rec) => vec![rec],
            MapOutdatedValue::Many(recs) => recs,
        };
        for rec in records {
            let dependency_type = non_empty(rec.pnpm_type.or(rec.npm_type));
            entries.push(OutdatedEntry {
                name: name.clone(),
                current: non_empty(rec.current),
                wanted: non_empty(rec.wanted),
                latest: non_empty(rec.latest),
                dependency_type,
            });
        }
    }

    entries.sort();
    entries.dedup();
    Ok(entries)
}

fn parse_yarn_classic_ndjson(
    stdout: &str,
    exit_code: i32,
) -> Result<Vec<OutdatedEntry>, OutdatedParseError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        if exit_code == 0 {
            return Ok(Vec::new());
        }
        return Err(OutdatedParseError::new(
            "yarn outdated exited with code 1 and produced empty stdout",
        ));
    }

    let mut entries = Vec::new();
    let mut parsed_any_line = false;

    for raw_line in trimmed.split('\n') {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let parsed: YarnClassicLine = sonic_rs::from_str(line).map_err(|err| {
            OutdatedParseError::new(format!("failed to parse yarn outdated NDJSON line: {err}"))
        })?;
        parsed_any_line = true;

        if parsed.kind != "table" {
            continue;
        }
        let Some(data_val) = parsed.data else {
            return Err(OutdatedParseError::new(
                "yarn outdated table line is missing \"data\" field",
            ));
        };
        let table: YarnClassicTable = sonic_rs::from_value(&data_val).map_err(|err| {
            OutdatedParseError::new(format!("failed to parse yarn outdated table data: {err}"))
        })?;

        let col = |target: &str| -> Option<usize> {
            table
                .head
                .iter()
                .position(|h| h.eq_ignore_ascii_case(target))
        };
        let pkg_idx = col("Package").unwrap_or(0);
        let cur_idx = col("Current").unwrap_or(1);
        let wan_idx = col("Wanted").unwrap_or(2);
        let lat_idx = col("Latest").unwrap_or(3);
        let typ_idx = col("Package Type");

        for row in table.body {
            let Some(name) = row.get(pkg_idx).filter(|s| !s.is_empty()).cloned() else {
                continue;
            };
            entries.push(OutdatedEntry {
                name,
                current: row.get(cur_idx).cloned().and_then(|s| non_empty(Some(s))),
                wanted: row.get(wan_idx).cloned().and_then(|s| non_empty(Some(s))),
                latest: row.get(lat_idx).cloned().and_then(|s| non_empty(Some(s))),
                dependency_type: typ_idx
                    .and_then(|i| row.get(i).cloned())
                    .and_then(|s| non_empty(Some(s))),
            });
        }
    }

    if !parsed_any_line && exit_code != 0 {
        return Err(OutdatedParseError::new(
            "yarn outdated exited with code 1 and produced no valid NDJSON lines",
        ));
    }

    entries.sort();
    entries.dedup();
    Ok(entries)
}

/// Parse `outdated` CLI stdout for `kind` into a deterministically sorted list of [`OutdatedEntry`].
pub fn parse_outdated_output(
    kind: AgentKind,
    stdout: &str,
    exit_code: i32,
) -> Result<Vec<OutdatedEntry>, OutdatedParseError> {
    match kind {
        AgentKind::Npm | AgentKind::Pnpm => parse_npm_or_pnpm_json(stdout, exit_code),
        AgentKind::YarnClassic => parse_yarn_classic_ndjson(stdout, exit_code),
        AgentKind::YarnBerry => Err(OutdatedParseError::new(
            "outdated output parsing is not supported for yarn-berry",
        )),
    }
}
