//! Install state helpers and deterministic state diffing.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The packages of a project by location (relative to the project root with `/` separators).
pub type InstallState = BTreeMap<String, PackageState>;

/// The package that a location resolves to in an isolated layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub name: String,
    pub version: Option<String>,
    pub realpath: String,
    pub local: bool,
}

/// A package added, removed, or updated at an absolute path below the real project root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageChange {
    pub name: String,
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<PackageState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<PackageState>,
}

/// Deterministic diff between two install states with resolved absolute paths.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StateDiff {
    pub added: Vec<PackageChange>,
    pub removed: Vec<PackageChange>,
    pub updated: Vec<PackageChange>,
}

/// Compute the deterministic diff between two install states, resolving each location
/// relative to `root`.
pub fn diff_state_with_root(root: &Path, before: &InstallState, after: &InstallState) -> StateDiff {
    let before_vec: Vec<(String, PackageState)> =
        before.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    let after_vec: Vec<(String, PackageState)> =
        after.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    let raw = diff_state(before_vec, after_vec);
    let convert = |items: Vec<RawPackageChange>| -> Vec<PackageChange> {
        items
            .into_iter()
            .map(|c| PackageChange {
                name: c.name,
                path: root.join(&c.location),
                before: c.before,
                after: c.after,
            })
            .collect()
    };
    StateDiff {
        added: convert(raw.added),
        removed: convert(raw.removed),
        updated: convert(raw.updated),
    }
}

/// Insert an isolated-layout package into `state` using a POSIX relative location key.
pub fn insert_isolated_target(
    state: &mut InstallState,
    real_root: &Path,
    path: &Path,
    target: Target,
) {
    let rel = relative_posix(real_root, path);
    let resolution = if target.local {
        format!("link:{}", target.realpath)
    } else {
        target.realpath.clone()
    };
    state.insert(
        rel,
        PackageState {
            name: target.name,
            version: target.version,
            resolution,
            local: target.local,
            realpath: target.realpath,
        },
    );
}

/// Compute a POSIX relative path (`/` separators) from `base` to `target`.
pub fn relative_posix(base: &Path, target: &Path) -> String {
    use std::path::Component;
    let base_parts: Vec<Component<'_>> = base.components().collect();
    let target_parts: Vec<Component<'_>> = target.components().collect();
    let mut common = 0;
    while common < base_parts.len()
        && common < target_parts.len()
        && base_parts[common] == target_parts[common]
    {
        common += 1;
    }
    let mut parts: Vec<String> = Vec::new();
    for comp in &base_parts[common..] {
        if matches!(comp, Component::Normal(_)) {
            parts.push("..".to_string());
        }
    }
    for comp in &target_parts[common..] {
        match comp {
            Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
            Component::ParentDir => parts.push("..".to_string()),
            _ => {}
        }
    }
    parts.join("/")
}

/// A package installed at a location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageState {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub resolution: String,
    pub local: bool,
    pub realpath: String,
}

/// Immutable, pre-sorted index of installed packages supporting O(1) lookup by package name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackageIndex {
    packages: Vec<PackageState>,
    by_name: HashMap<String, usize>,
}

impl PackageIndex {
    /// Build a deterministic [`PackageIndex`] from an [`InstallState`].
    ///
    /// Entries are sorted once by `(name, realpath)`. When multiple installed packages share the
    /// same `name`, [`Self::get_by_name`] resolves to the entry with the lowest `realpath`.
    pub fn from_state(state: InstallState) -> Self {
        let mut packages: Vec<PackageState> = state.into_values().collect();
        packages.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.realpath.cmp(&b.realpath))
        });

        let mut by_name = HashMap::with_capacity(packages.len());
        for (idx, pkg) in packages.iter().enumerate() {
            by_name.entry(pkg.name.clone()).or_insert(idx);
        }

        Self { packages, by_name }
    }

    /// Look up an installed package by `name` in O(1) time.
    pub fn get_by_name(&self, name: &str) -> Option<&PackageState> {
        self.by_name.get(name).map(|&idx| &self.packages[idx])
    }

    /// Return all indexed packages pre-sorted by `(name, realpath)`.
    pub fn packages(&self) -> &[PackageState] {
        &self.packages
    }
}

/// A package added, removed, or updated at a relative location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawPackageChange {
    pub location: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<PackageState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<PackageState>,
}

/// Deterministic diff between two install states (relative locations; Node resolves absolute paths).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawStateDiff {
    pub added: Vec<RawPackageChange>,
    pub removed: Vec<RawPackageChange>,
    pub updated: Vec<RawPackageChange>,
}

/// Split a specifier `<name>@<rest>`, whose name may be scoped.
pub fn split_name(spec: &str) -> (String, String) {
    let start = usize::from(spec.starts_with('@'));
    if start >= spec.len() {
        return (spec.to_string(), String::new());
    }
    let Some(offset) = spec[start..].find('@') else {
        return (spec.to_string(), String::new());
    };
    let index = start + offset;
    if index == 0 {
        return (spec.to_string(), String::new());
    }
    (spec[..index].to_string(), spec[index + 1..].to_string())
}

/// The dependency name slice of a location, i.e. the path below its last `node_modules/` folder.
#[inline]
pub fn name_of_str(location: &str) -> &str {
    const MARKER: &str = "node_modules/";
    match location.rfind(MARKER) {
        Some(index) => &location[index + MARKER.len()..],
        None => location,
    }
}

/// The dependency name of a location, i.e. the path below its last `node_modules/` folder.
pub fn name_of(location: &str) -> String {
    name_of_str(location).to_string()
}

/// Sort entries by location key and deduplicate equal keys keeping the last value
/// (matching `Map` / `BTreeMap::from_iter` semantics) without cloning keys.
fn sort_entries(mut entries: Vec<(String, PackageState)>) -> Vec<(String, PackageState)> {
    entries.sort_by(|a, b| a.0.cmp(&b.0));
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

/// Compute the deterministic diff between two install states via a single-pass sorted merge.
pub fn diff_state(
    before: Vec<(String, PackageState)>,
    after: Vec<(String, PackageState)>,
) -> RawStateDiff {
    let mut before_iter = sort_entries(before).into_iter().peekable();
    let mut after_iter = sort_entries(after).into_iter().peekable();

    let mut diff = RawStateDiff {
        added: Vec::new(),
        removed: Vec::new(),
        updated: Vec::new(),
    };

    loop {
        match (before_iter.peek(), after_iter.peek()) {
            (Some((bk, _)), Some((ak, _))) => match bk.cmp(ak) {
                Ordering::Less => {
                    let (location, before_pkg) = before_iter.next().unwrap();
                    let name = name_of(&location);
                    diff.removed.push(RawPackageChange {
                        location,
                        name,
                        before: Some(before_pkg),
                        after: None,
                    });
                }
                Ordering::Greater => {
                    let (location, after_pkg) = after_iter.next().unwrap();
                    let name = name_of(&location);
                    diff.added.push(RawPackageChange {
                        location,
                        name,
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
                        let name = name_of(&location);
                        diff.updated.push(RawPackageChange {
                            location,
                            name,
                            before: Some(before_pkg),
                            after: Some(after_pkg),
                        });
                    }
                }
            },
            (Some(_), None) => {
                for (location, before_pkg) in before_iter {
                    let name = name_of(&location);
                    diff.removed.push(RawPackageChange {
                        location,
                        name,
                        before: Some(before_pkg),
                        after: None,
                    });
                }
                break;
            }
            (None, Some(_)) => {
                for (location, after_pkg) in after_iter {
                    let name = name_of(&location);
                    diff.added.push(RawPackageChange {
                        location,
                        name,
                        before: None,
                        after: Some(after_pkg),
                    });
                }
                break;
            }
            (None, None) => break,
        }
    }

    diff
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(name: &str, resolution: &str, realpath: &str, local: bool) -> PackageState {
        PackageState {
            name: name.into(),
            version: Some("1.0.0".into()),
            resolution: resolution.into(),
            local,
            realpath: realpath.into(),
        }
    }

    #[test]
    fn splits_scoped_and_unscoped_specs() {
        assert_eq!(split_name("alpha@1.0.0"), ("alpha".into(), "1.0.0".into()));
        assert_eq!(
            split_name("@scope/alpha@1.0.0"),
            ("@scope/alpha".into(), "1.0.0".into())
        );
        assert_eq!(
            split_name("@scope/alpha"),
            ("@scope/alpha".into(), "".into())
        );
        assert_eq!(split_name("alpha"), ("alpha".into(), "".into()));
    }

    #[test]
    fn extracts_name_of_location() {
        assert_eq!(name_of("node_modules/alpha"), "alpha");
        assert_eq!(name_of("node_modules/@scope/alpha"), "@scope/alpha");
        assert_eq!(name_of("node_modules/a/node_modules/@scope/b"), "@scope/b");
        assert_eq!(name_of("plain/path"), "plain/path");
    }

    #[test]
    fn diffs_added_removed_updated_and_unchanged() {
        let before = vec![
            (
                "node_modules/unchanged".into(),
                pkg("unchanged", "sha-1", "/p/node_modules/unchanged", false),
            ),
            (
                "node_modules/removed".into(),
                pkg("removed", "sha-r", "/p/node_modules/removed", false),
            ),
            (
                "node_modules/moved".into(),
                pkg("moved", "sha-m", "/shared/moved", false),
            ),
            (
                "node_modules/local".into(),
                pkg("local", "link:/local", "/local", true),
            ),
        ];
        let after = vec![
            (
                "node_modules/unchanged".into(),
                pkg("unchanged", "sha-1", "/p/node_modules/unchanged", false),
            ),
            (
                "node_modules/added".into(),
                pkg("added", "sha-a", "/p/node_modules/added", false),
            ),
            (
                "node_modules/moved".into(),
                pkg("moved", "sha-m", "/p/node_modules/moved", false),
            ),
            (
                "node_modules/local".into(),
                pkg("local", "link:/local", "/local", true),
            ),
        ];

        let diff = diff_state(before, after);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].name, "added");
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.removed[0].name, "removed");
        let updated_names: Vec<&str> = diff.updated.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(updated_names, vec!["local", "moved"]);
    }

    #[test]
    fn preserves_lexicographical_order_and_last_value_for_duplicates() {
        let before = vec![
            (
                "node_modules/z-pkg".into(),
                pkg("z-pkg", "sha-z", "/p/node_modules/z-pkg", false),
            ),
            (
                "node_modules/@scope/a".into(),
                pkg("@scope/a", "sha-1", "/p/node_modules/@scope/a", false),
            ),
            (
                "node_modules/@scope/a".into(),
                pkg("@scope/a", "sha-2", "/p/node_modules/@scope/a", false),
            ),
            (
                "node_modules/parent/node_modules/bundled".into(),
                pkg(
                    "bundled",
                    "1.0.0 sha-p1",
                    "/p/node_modules/parent/node_modules/bundled",
                    false,
                ),
            ),
        ];
        let after = vec![
            (
                "node_modules/m-pkg".into(),
                pkg("m-pkg", "sha-m", "/p/node_modules/m-pkg", false),
            ),
            (
                "node_modules/@scope/a".into(),
                pkg("@scope/a", "sha-2", "/p/node_modules/@scope/a", false),
            ),
            (
                "node_modules/@scope/b".into(),
                pkg("@scope/b", "sha-b", "/p/node_modules/@scope/b", false),
            ),
            (
                "node_modules/parent/node_modules/bundled".into(),
                pkg(
                    "bundled",
                    "1.0.0 sha-p2",
                    "/p/node_modules/parent/node_modules/bundled",
                    false,
                ),
            ),
        ];

        let diff = diff_state(before, after);
        let added_locs: Vec<&str> = diff.added.iter().map(|c| c.location.as_str()).collect();
        assert_eq!(
            added_locs,
            vec!["node_modules/@scope/b", "node_modules/m-pkg"]
        );
        let removed_locs: Vec<&str> = diff.removed.iter().map(|c| c.location.as_str()).collect();
        assert_eq!(removed_locs, vec!["node_modules/z-pkg"]);
        // `@scope/a` last-wins value matches `after` so it must NOT be in `updated`.
        let updated_locs: Vec<&str> = diff.updated.iter().map(|c| c.location.as_str()).collect();
        assert_eq!(
            updated_locs,
            vec!["node_modules/parent/node_modules/bundled"]
        );
    }

    #[test]
    fn handles_empty_states() {
        let empty = diff_state(Vec::new(), Vec::new());
        assert!(empty.added.is_empty());
        assert!(empty.removed.is_empty());
        assert!(empty.updated.is_empty());
    }

    #[test]
    fn package_index_sorts_deterministically_and_picks_lowest_realpath_for_duplicates() {
        let mut state = InstallState::new();
        state.insert(
            "node_modules/zeta".into(),
            pkg("zeta", "sha-z", "/proj/node_modules/zeta", false),
        );
        state.insert(
            "node_modules/dup".into(),
            pkg("dup", "sha-2", "/proj/node_modules/b/dup", false),
        );
        state.insert(
            "node_modules/nested/node_modules/dup".into(),
            pkg("dup", "sha-1", "/proj/node_modules/a/dup", false),
        );
        state.insert(
            "node_modules/other/node_modules/dup".into(),
            pkg("dup", "sha-3", "/proj/node_modules/c/dup", false),
        );
        state.insert(
            "node_modules/@scope/alpha".into(),
            pkg(
                "@scope/alpha",
                "sha-a",
                "/proj/node_modules/@scope/alpha",
                false,
            ),
        );

        let index = PackageIndex::from_state(state);

        let ordered: Vec<(&str, &str)> = index
            .packages()
            .iter()
            .map(|p| (p.name.as_str(), p.realpath.as_str()))
            .collect();
        assert_eq!(
            ordered,
            vec![
                ("@scope/alpha", "/proj/node_modules/@scope/alpha"),
                ("dup", "/proj/node_modules/a/dup"),
                ("dup", "/proj/node_modules/b/dup"),
                ("dup", "/proj/node_modules/c/dup"),
                ("zeta", "/proj/node_modules/zeta"),
            ]
        );

        let dup = index.get_by_name("dup").expect("dup should be indexed");
        assert_eq!(dup.realpath, "/proj/node_modules/a/dup");
        assert_eq!(dup.resolution, "sha-1");

        let alpha = index
            .get_by_name("@scope/alpha")
            .expect("@scope/alpha should be indexed");
        assert_eq!(alpha.realpath, "/proj/node_modules/@scope/alpha");

        assert!(index.get_by_name("nonexistent").is_none());
    }
}
