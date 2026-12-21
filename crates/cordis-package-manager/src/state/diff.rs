use std::cmp::Ordering;
use std::path::Path;

use super::path::name_of;
use super::types::{
    InstallState, PackageChange, PackageState, RawPackageChange, RawStateDiff, StateDiff,
};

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
