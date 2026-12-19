//! Install state helpers and deterministic state diffing.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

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

/// The dependency name of a location, i.e. the path below its last `node_modules/` folder.
pub fn name_of(location: &str) -> String {
    const MARKER: &str = "node_modules/";
    match location.rfind(MARKER) {
        Some(index) => location[index + MARKER.len()..].to_string(),
        None => location.to_string(),
    }
}

/// Compute the deterministic diff between two install states.
pub fn diff_state(
    before: Vec<(String, PackageState)>,
    after: Vec<(String, PackageState)>,
) -> RawStateDiff {
    let mut before_map: BTreeMap<String, PackageState> = before.into_iter().collect();
    let mut after_map: BTreeMap<String, PackageState> = after.into_iter().collect();

    let mut locations = BTreeSet::new();
    for k in before_map.keys() {
        locations.insert(k.clone());
    }
    for k in after_map.keys() {
        locations.insert(k.clone());
    }

    let mut diff = RawStateDiff {
        added: Vec::new(),
        removed: Vec::new(),
        updated: Vec::new(),
    };

    for location in locations {
        let before_pkg = before_map.remove(&location);
        let after_pkg = after_map.remove(&location);
        let name = name_of(&location);

        match (before_pkg, after_pkg) {
            (None, Some(after_pkg)) => {
                diff.added.push(RawPackageChange {
                    location,
                    name,
                    before: None,
                    after: Some(after_pkg),
                });
            }
            (Some(before_pkg), None) => {
                diff.removed.push(RawPackageChange {
                    location,
                    name,
                    before: Some(before_pkg),
                    after: None,
                });
            }
            (Some(before_pkg), Some(after_pkg)) => {
                if after_pkg.local
                    || before_pkg.resolution != after_pkg.resolution
                    || before_pkg.realpath != after_pkg.realpath
                {
                    diff.updated.push(RawPackageChange {
                        location,
                        name,
                        before: Some(before_pkg),
                        after: Some(after_pkg),
                    });
                }
            }
            (None, None) => {}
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
}
