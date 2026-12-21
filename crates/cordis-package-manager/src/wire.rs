//! Typed `serde` models and binary `postcard` wire endpoints for `cordis-package-manager`.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};

pub use crate::manifest::{DependencyChange, DependencySection, ManifestValue};
use crate::manifest::{
    ManifestError, apply_changes, apply_sectioned_changes, normalize_changes,
    normalize_sectioned_changes, stringify_manifest,
};
use crate::pnpm_path::{ParsedDepPath, parse_dep_path};
use crate::state::{PackageState, RawPackageChange, RawStateDiff, name_of_str, split_name};
use crate::yarn_classic::parse_lock_versions_pairs;

/// Controls whether package installation is allowed to mutate lockfiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum LockfileMode {
    /// Allow the package manager to update lockfiles when resolving changes (default).
    #[default]
    Mutable,
    /// Require lockfiles to remain unchanged and fail if out of sync with `package.json`.
    Frozen,
}

impl LockfileMode {
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) const fn index(self) -> usize {
        match self {
            Self::Mutable => 0,
            Self::Frozen => 1,
        }
    }
}

/// Controls network usage during package installation and recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum NetworkMode {
    /// Allow normal network access (default).
    #[default]
    Online,
    /// Prefer cached/local packages when available, falling back to network if needed.
    PreferOffline,
    /// Prohibit network requests and install strictly from the local cache/store.
    Offline,
}

impl NetworkMode {
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) const fn index(self) -> usize {
        match self {
            Self::Online => 0,
            Self::PreferOffline => 1,
            Self::Offline => 2,
        }
    }
}

/// Positional wire representation of `InstallOptions` compatible with binary `postcard`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WireInstallOptions {
    pub lockfile_mode: LockfileMode,
    pub network_mode: NetworkMode,
    pub default_section: DependencySection,
}

impl WireInstallOptions {
    /// Create wire install options with [`LockfileMode::Frozen`] and [`NetworkMode::Online`].
    pub const fn frozen() -> Self {
        Self {
            lockfile_mode: LockfileMode::Frozen,
            network_mode: NetworkMode::Online,
            default_section: DependencySection::Dependencies,
        }
    }

    /// Create wire install options with [`LockfileMode::Mutable`] and [`NetworkMode::Offline`].
    pub const fn offline() -> Self {
        Self {
            lockfile_mode: LockfileMode::Mutable,
            network_mode: NetworkMode::Offline,
            default_section: DependencySection::Dependencies,
        }
    }

    /// Create wire install options with [`LockfileMode::Frozen`] and [`NetworkMode::Offline`].
    pub const fn frozen_offline() -> Self {
        Self {
            lockfile_mode: LockfileMode::Frozen,
            network_mode: NetworkMode::Offline,
            default_section: DependencySection::Dependencies,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl From<&crate::service::InstallOptions> for WireInstallOptions {
    fn from(value: &crate::service::InstallOptions) -> Self {
        Self {
            lockfile_mode: value.lockfile_mode,
            network_mode: value.network_mode,
            default_section: value.default_section,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl From<WireInstallOptions> for crate::service::InstallOptions {
    fn from(value: WireInstallOptions) -> Self {
        Self {
            cancel: None,
            lockfile_mode: value.lockfile_mode,
            network_mode: value.network_mode,
            default_section: value.default_section,
        }
    }
}

/// Controls whether `PackageManager::update` upgrades within manifest semver ranges
/// or to the latest available registry versions, compatible with binary `postcard`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum UpdateMode {
    /// Upgrade lockfile-pinned dependencies within declared `package.json` ranges (default).
    #[default]
    Range,
    /// Upgrade dependencies to the latest available versions, ignoring manifest ranges.
    Latest,
}

impl UpdateMode {
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) const fn index(self) -> usize {
        match self {
            Self::Range => 0,
            Self::Latest => 1,
        }
    }
}

/// Positional wire representation of `UpdateOptions` compatible with binary `postcard`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WireUpdateOptions {
    pub mode: UpdateMode,
    pub network_mode: NetworkMode,
}

impl WireUpdateOptions {
    /// Create wire update options with [`UpdateMode::Latest`] and [`NetworkMode::Online`].
    pub const fn latest() -> Self {
        Self {
            mode: UpdateMode::Latest,
            network_mode: NetworkMode::Online,
        }
    }

    /// Create wire update options with [`UpdateMode::Range`] and [`NetworkMode::Offline`].
    pub const fn offline() -> Self {
        Self {
            mode: UpdateMode::Range,
            network_mode: NetworkMode::Offline,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl From<&crate::service::UpdateOptions> for WireUpdateOptions {
    fn from(value: &crate::service::UpdateOptions) -> Self {
        Self {
            mode: value.mode,
            network_mode: value.network_mode,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl From<WireUpdateOptions> for crate::service::UpdateOptions {
    fn from(value: WireUpdateOptions) -> Self {
        Self {
            cancel: None,
            mode: value.mode,
            network_mode: value.network_mode,
        }
    }
}

/// Positional wire representation of [`ParsedDepPath`] compatible with binary `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireParsedDepPath {
    pub name: String,
    pub version: Option<String>,
    pub local: bool,
}

impl From<ParsedDepPath> for WireParsedDepPath {
    fn from(value: ParsedDepPath) -> Self {
        Self {
            name: value.name,
            version: value.version,
            local: value.local,
        }
    }
}

/// Positional wire representation of [`PackageState`] compatible with binary `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WirePackageState {
    pub name: String,
    pub version: Option<String>,
    pub resolution: String,
    pub local: bool,
    pub realpath: String,
}

/// A single package node along a reverse dependency chain, compatible with binary `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WhyNode {
    pub name: String,
    pub version: Option<String>,
    pub realpath: String,
}

/// A cycle-free reverse dependency chain from a target package back to a root dependency
/// (or a terminal ancestor with no recorded dependents), compatible with binary `postcard`.
///
/// `nodes` is ordered from the matched target package (`nodes[0]`) back to the outermost
/// dependent (`nodes[nodes.len() - 1]`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WhyPath {
    pub nodes: Vec<WhyNode>,
    pub reaches_root: bool,
}

/// Result of a reverse dependency (`why`) query, compatible with binary `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WhyReport {
    pub target: String,
    pub paths: Vec<WhyPath>,
}

/// Query options for forward dependency tree traversal, compatible with binary `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TreeOptions {
    pub max_depth: Option<usize>,
    pub root_package: Option<String>,
}

/// A single node in a forward dependency tree traversal, compatible with binary `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeNode {
    pub name: String,
    pub version: Option<String>,
    pub realpath: String,
    pub deduped: bool,
    pub cycle: bool,
    pub children: Vec<TreeNode>,
}

/// Result of a forward dependency tree query, compatible with binary `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TreeReport {
    pub roots: Vec<TreeNode>,
}

/// A single physical package instance in a duplicate package report, compatible with binary `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateInstance {
    pub version: Option<String>,
    pub realpath: String,
    pub is_root: bool,
}

/// A package installed with two or more distinct versions or physical instances,
/// compatible with binary `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicatePackage {
    pub name: String,
    pub instances: Vec<DuplicateInstance>,
}

/// Result of a duplicate package query, compatible with binary `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DuplicatesReport {
    pub duplicates: Vec<DuplicatePackage>,
}

/// Normalized outdated package record returned by `PackageManager::outdated`,
/// compatible with binary `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OutdatedEntry {
    pub name: String,
    pub current: Option<String>,
    pub wanted: Option<String>,
    pub latest: Option<String>,
    pub dependency_type: Option<String>,
}

/// Vulnerability severity level ordered from lowest (`Info`) to highest (`Critical`),
/// compatible with binary `postcard`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub enum AuditSeverity {
    #[default]
    Info,
    Low,
    Moderate,
    High,
    Critical,
}

impl AuditSeverity {
    /// Return the canonical lowercase severity string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Moderate => "moderate",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Parse a case-insensitive severity label without regex.
    pub fn parse(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        if trimmed.eq_ignore_ascii_case("info") {
            Some(Self::Info)
        } else if trimmed.eq_ignore_ascii_case("low") {
            Some(Self::Low)
        } else if trimmed.eq_ignore_ascii_case("moderate") || trimmed.eq_ignore_ascii_case("medium")
        {
            Some(Self::Moderate)
        } else if trimmed.eq_ignore_ascii_case("high") {
            Some(Self::High)
        } else if trimmed.eq_ignore_ascii_case("critical") {
            Some(Self::Critical)
        } else {
            None
        }
    }
}

/// Controls which dependency groups are scanned by `PackageManager::audit`,
/// compatible with binary `postcard`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum AuditScope {
    /// Audit all installed dependencies (default).
    #[default]
    All,
    /// Audit production dependencies only.
    Prod,
}

impl AuditScope {
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) const fn index(self) -> usize {
        match self {
            Self::All => 0,
            Self::Prod => 1,
        }
    }
}

/// Normalized security advisory record returned by `PackageManager::audit`,
/// compatible with binary `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditAdvisory {
    pub id: Option<String>,
    pub package: String,
    pub severity: AuditSeverity,
    pub title: String,
    pub url: Option<String>,
    pub vulnerable_versions: Option<String>,
    pub patched_versions: Option<String>,
    pub fix_available: bool,
    pub cves: Vec<String>,
    pub paths: Vec<String>,
}

/// Aggregated vulnerability counts by severity level, compatible with binary `postcard`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AuditSummary {
    pub info: u32,
    pub low: u32,
    pub moderate: u32,
    pub high: u32,
    pub critical: u32,
    pub total: u32,
}

impl AuditSummary {
    /// Increment the counter for `severity` and `total` in a single pass.
    pub fn record(&mut self, severity: AuditSeverity) {
        match severity {
            AuditSeverity::Info => self.info = self.info.saturating_add(1),
            AuditSeverity::Low => self.low = self.low.saturating_add(1),
            AuditSeverity::Moderate => self.moderate = self.moderate.saturating_add(1),
            AuditSeverity::High => self.high = self.high.saturating_add(1),
            AuditSeverity::Critical => self.critical = self.critical.saturating_add(1),
        }
        self.total = self.total.saturating_add(1);
    }
}

/// Normalized dependency vulnerability audit report returned by `PackageManager::audit`,
/// compatible with binary `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AuditReport {
    pub advisories: Vec<AuditAdvisory>,
    pub summary: AuditSummary,
    pub scope: AuditScope,
    pub min_severity: Option<AuditSeverity>,
    pub threshold_exceeded: bool,
}

/// Positional wire representation of `AuditOptions` compatible with binary `postcard`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WireAuditOptions {
    pub scope: AuditScope,
    pub min_severity: Option<AuditSeverity>,
}

#[cfg(not(target_arch = "wasm32"))]
impl From<&crate::service::AuditOptions> for WireAuditOptions {
    fn from(value: &crate::service::AuditOptions) -> Self {
        Self {
            scope: value.scope,
            min_severity: value.min_severity,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl From<WireAuditOptions> for crate::service::AuditOptions {
    fn from(value: WireAuditOptions) -> Self {
        Self {
            scope: value.scope,
            min_severity: value.min_severity,
            ..Self::default()
        }
    }
}

impl From<PackageState> for WirePackageState {
    fn from(value: PackageState) -> Self {
        Self {
            name: value.name,
            version: value.version,
            resolution: value.resolution,
            local: value.local,
            realpath: value.realpath,
        }
    }
}

impl From<WirePackageState> for PackageState {
    fn from(value: WirePackageState) -> Self {
        Self {
            name: value.name,
            version: value.version,
            resolution: value.resolution,
            local: value.local,
            realpath: value.realpath,
        }
    }
}

/// Positional wire representation of [`RawPackageChange`] compatible with binary `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WirePackageChange {
    pub location: String,
    pub name: String,
    pub before: Option<WirePackageState>,
    pub after: Option<WirePackageState>,
}

impl From<RawPackageChange> for WirePackageChange {
    fn from(value: RawPackageChange) -> Self {
        Self {
            location: value.location,
            name: value.name,
            before: value.before.map(Into::into),
            after: value.after.map(Into::into),
        }
    }
}

/// Positional wire representation of [`RawStateDiff`] compatible with binary `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireStateDiff {
    pub added: Vec<WirePackageChange>,
    pub removed: Vec<WirePackageChange>,
    pub updated: Vec<WirePackageChange>,
}

impl From<RawStateDiff> for WireStateDiff {
    fn from(value: RawStateDiff) -> Self {
        Self {
            added: value.added.into_iter().map(Into::into).collect(),
            removed: value.removed.into_iter().map(Into::into).collect(),
            updated: value.updated.into_iter().map(Into::into).collect(),
        }
    }
}

/// Positional wire request payload for `diff_state_bytes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireDiffStateRequest {
    pub before: Vec<(String, WirePackageState)>,
    pub after: Vec<(String, WirePackageState)>,
}

/// Request payload for applying dependency changes to a manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApplyChangesRequest {
    pub manifest: ManifestValue,
    pub changes: Vec<(String, Option<String>)>,
}

/// Request payload for applying section-targeted dependency changes to a manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApplySectionedChangesRequest {
    pub manifest: ManifestValue,
    pub changes: Vec<DependencyChange>,
}

/// Request payload for format-preserving `package.json` serialization.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StringifyManifestRequest {
    pub manifest: ManifestValue,
    pub original: String,
}

/// Wire-level error distinguishing binary `postcard` codec errors from domain validation errors.
#[derive(Debug)]
pub enum WireError {
    Postcard(postcard::Error),
    Domain(String),
}

impl From<postcard::Error> for WireError {
    fn from(err: postcard::Error) -> Self {
        Self::Postcard(err)
    }
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Postcard(err) => err.fmt(f),
            Self::Domain(msg) => f.write_str(msg),
        }
    }
}

/// Apply dependency changes directly on a typed [`ManifestValue`].
pub fn apply_changes_typed(
    mut manifest: ManifestValue,
    changes: &[(String, Option<String>)],
) -> ManifestValue {
    apply_changes(&mut manifest, changes);
    manifest
}

/// Apply section-targeted dependency changes directly on a typed [`ManifestValue`].
pub fn apply_sectioned_changes_typed(
    mut manifest: ManifestValue,
    changes: &[DependencyChange],
) -> ManifestValue {
    apply_sectioned_changes(&mut manifest, changes);
    manifest
}

/// Format a typed [`ManifestValue`] directly as on-disk `package.json` preserving formatting of `original`.
pub fn stringify_manifest_typed(
    manifest: ManifestValue,
    original: &str,
) -> Result<String, ManifestError> {
    stringify_manifest(&manifest, original)
}

fn decode_exact<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, postcard::Error> {
    let (value, trailing) = postcard::take_from_bytes(bytes)?;
    if !trailing.is_empty() {
        return Err(postcard::Error::DeserializeBadEncoding);
    }
    Ok(value)
}

/// Binary `postcard` endpoint for `normalize_changes`.
pub fn normalize_changes_bytes(bytes: &[u8]) -> Result<Vec<u8>, WireError> {
    let entries: Vec<(String, Option<String>)> = decode_exact(bytes)?;
    let normalized = normalize_changes(entries).map_err(WireError::Domain)?;
    Ok(postcard::to_allocvec(&normalized)?)
}

/// Binary `postcard` endpoint for `normalize_sectioned_changes`.
pub fn normalize_sectioned_changes_bytes(bytes: &[u8]) -> Result<Vec<u8>, WireError> {
    let entries: Vec<DependencyChange> = decode_exact(bytes)?;
    let normalized = normalize_sectioned_changes(entries).map_err(WireError::Domain)?;
    Ok(postcard::to_allocvec(&normalized)?)
}

/// Binary `postcard` endpoint for `apply_changes`.
pub fn apply_changes_bytes(bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let req: ApplyChangesRequest = decode_exact(bytes)?;
    let updated = apply_changes_typed(req.manifest, &req.changes);
    postcard::to_allocvec(&updated)
}

/// Binary `postcard` endpoint for `apply_sectioned_changes`.
pub fn apply_sectioned_changes_bytes(bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let req: ApplySectionedChangesRequest = decode_exact(bytes)?;
    let updated = apply_sectioned_changes_typed(req.manifest, &req.changes);
    postcard::to_allocvec(&updated)
}

/// Binary `postcard` endpoint for `stringify_manifest`.
pub fn stringify_manifest_bytes(bytes: &[u8]) -> Result<Vec<u8>, WireError> {
    let req: StringifyManifestRequest = decode_exact(bytes)?;
    let text = stringify_manifest_typed(req.manifest, &req.original)
        .map_err(|err| WireError::Domain(err.to_string()))?;
    Ok(postcard::to_allocvec(&text)?)
}

/// Binary `postcard` endpoint for `parse_dep_path`.
pub fn parse_dep_path_bytes(bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let dep_path: &str = decode_exact(bytes)?;
    let parsed: Option<WireParsedDepPath> = parse_dep_path(dep_path).map(Into::into);
    postcard::to_allocvec(&parsed)
}

/// Binary `postcard` endpoint for batch `parse_dep_path`.
pub fn parse_dep_path_batch_bytes(bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let dep_paths: Vec<&str> = decode_exact(bytes)?;
    let parsed: Vec<Option<WireParsedDepPath>> = dep_paths
        .into_iter()
        .map(|dep_path| parse_dep_path(dep_path).map(Into::into))
        .collect();
    postcard::to_allocvec(&parsed)
}

/// Binary `postcard` endpoint for `split_name`.
pub fn split_name_bytes(bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let spec: &str = decode_exact(bytes)?;
    let pair = split_name(spec);
    postcard::to_allocvec(&pair)
}

#[derive(Serialize, Deserialize)]
struct WirePackageStateRef<'a> {
    name: &'a str,
    version: Option<&'a str>,
    resolution: &'a str,
    local: bool,
    realpath: &'a str,
}

#[derive(Serialize)]
struct WirePackageChangeRef<'a> {
    location: &'a str,
    name: &'a str,
    before: Option<WirePackageStateRef<'a>>,
    after: Option<WirePackageStateRef<'a>>,
}

#[derive(Serialize)]
struct WireStateDiffRef<'a> {
    added: Vec<WirePackageChangeRef<'a>>,
    removed: Vec<WirePackageChangeRef<'a>>,
    updated: Vec<WirePackageChangeRef<'a>>,
}

#[derive(Deserialize)]
struct WireDiffStateRequestRef<'a> {
    #[serde(borrow)]
    before: Vec<(&'a str, WirePackageStateRef<'a>)>,
    #[serde(borrow)]
    after: Vec<(&'a str, WirePackageStateRef<'a>)>,
}

fn sort_borrowed_entries<'a>(
    mut entries: Vec<(&'a str, WirePackageStateRef<'a>)>,
) -> Vec<(&'a str, WirePackageStateRef<'a>)> {
    entries.sort_by(|a, b| a.0.cmp(b.0));
    if entries.len() > 1 {
        let mut write = 0;
        for read in 1..entries.len() {
            if entries[read].0 == entries[write].0 {
                entries.swap(write, read);
            } else {
                write += 1;
                if write != read {
                    entries.swap(write, read);
                }
            }
        }
        entries.truncate(write + 1);
    }
    entries
}

/// Binary `postcard` endpoint for `diff_state` using zero-copy borrowed strings.
pub fn diff_state_bytes(bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let req: WireDiffStateRequestRef<'_> = decode_exact(bytes)?;
    let mut before_iter = sort_borrowed_entries(req.before).into_iter().peekable();
    let mut after_iter = sort_borrowed_entries(req.after).into_iter().peekable();

    let mut diff = WireStateDiffRef {
        added: Vec::new(),
        removed: Vec::new(),
        updated: Vec::new(),
    };

    loop {
        match (before_iter.peek(), after_iter.peek()) {
            (Some(&(bk, _)), Some(&(ak, _))) => match bk.cmp(ak) {
                Ordering::Less => {
                    let (location, before_pkg) = before_iter.next().unwrap();
                    diff.removed.push(WirePackageChangeRef {
                        location,
                        name: name_of_str(location),
                        before: Some(before_pkg),
                        after: None,
                    });
                }
                Ordering::Greater => {
                    let (location, after_pkg) = after_iter.next().unwrap();
                    diff.added.push(WirePackageChangeRef {
                        location,
                        name: name_of_str(location),
                        before: None,
                        after: Some(after_pkg),
                    });
                }
                Ordering::Equal => {
                    let (location, before_pkg) = before_iter.next().unwrap();
                    let (_, after_pkg) = after_iter.next().unwrap();
                    if after_pkg.local
                        || before_pkg.resolution != after_pkg.resolution
                        || before_pkg.realpath != after_pkg.realpath
                    {
                        diff.updated.push(WirePackageChangeRef {
                            location,
                            name: name_of_str(location),
                            before: Some(before_pkg),
                            after: Some(after_pkg),
                        });
                    }
                }
            },
            (Some(_), None) => {
                for (location, before_pkg) in before_iter {
                    diff.removed.push(WirePackageChangeRef {
                        location,
                        name: name_of_str(location),
                        before: Some(before_pkg),
                        after: None,
                    });
                }
                break;
            }
            (None, Some(_)) => {
                for (location, after_pkg) in after_iter {
                    diff.added.push(WirePackageChangeRef {
                        location,
                        name: name_of_str(location),
                        before: None,
                        after: Some(after_pkg),
                    });
                }
                break;
            }
            (None, None) => break,
        }
    }

    postcard::to_allocvec(&diff)
}

/// Binary `postcard` endpoint for `parse_lock_versions`.
pub fn parse_lock_versions_bytes(bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let text: &str = decode_exact(bytes)?;
    let versions = parse_lock_versions_pairs(text);
    postcard::to_allocvec(&versions)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postcard_wire_roundtrips_all_endpoints() {
        // normalize_changes_bytes
        let entries = vec![
            ("@scope/pkg".to_owned(), Some("^1.0.0".to_owned())),
            ("old".to_owned(), None),
        ];
        let norm_bytes =
            normalize_changes_bytes(&postcard::to_allocvec(&entries).unwrap()).unwrap();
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
        let str_bytes =
            stringify_manifest_bytes(&postcard::to_allocvec(&str_req).unwrap()).unwrap();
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
            parse_dep_path_batch_bytes(&postcard::to_allocvec(&empty_batch_input).unwrap())
                .unwrap();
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
}
