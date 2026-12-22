use std::cmp::Ordering;
use std::path::Path;

use super::types::{
    InstallState, PackageChange, PackageState, RawPackageChange, RawStateDiff, StateDiff,
};

fn is_updated(before: &PackageState, after: &PackageState) -> bool {
    after.local || before.resolution != after.resolution || before.realpath != after.realpath
}

/// Compute the deterministic diff between two install states, resolving each location
/// relative to `root`.
pub fn diff_state_with_root(root: &Path, before: &InstallState, after: &InstallState) -> StateDiff {
    let mut before_iter = before.iter().peekable();
    let mut after_iter = after.iter().peekable();

    let mut diff = StateDiff {
        added: Vec::new(),
        removed: Vec::new(),
        updated: Vec::new(),
    };

    loop {
        match (before_iter.peek(), after_iter.peek()) {
            (Some(&(bk, _)), Some(&(ak, _))) => match bk.cmp(ak) {
                Ordering::Less => {
                    let (location, before_pkg) = before_iter.next().unwrap();
                    diff.removed.push(PackageChange {
                        name: before_pkg.name.clone(),
                        path: root.join(location),
                        before: Some(before_pkg.clone()),
                        after: None,
                    });
                }
                Ordering::Greater => {
                    let (location, after_pkg) = after_iter.next().unwrap();
                    diff.added.push(PackageChange {
                        name: after_pkg.name.clone(),
                        path: root.join(location),
                        before: None,
                        after: Some(after_pkg.clone()),
                    });
                }
                Ordering::Equal => {
                    let (location, before_pkg) = before_iter.next().unwrap();
                    let (_, after_pkg) = after_iter.next().unwrap();
                    if is_updated(before_pkg, after_pkg) {
                        diff.updated.push(PackageChange {
                            name: after_pkg.name.clone(),
                            path: root.join(location),
                            before: Some(before_pkg.clone()),
                            after: Some(after_pkg.clone()),
                        });
                    }
                }
            },
            (Some(_), None) => {
                for (location, before_pkg) in before_iter {
                    diff.removed.push(PackageChange {
                        name: before_pkg.name.clone(),
                        path: root.join(location),
                        before: Some(before_pkg.clone()),
                        after: None,
                    });
                }
                break;
            }
            (None, Some(_)) => {
                for (location, after_pkg) in after_iter {
                    diff.added.push(PackageChange {
                        name: after_pkg.name.clone(),
                        path: root.join(location),
                        before: None,
                        after: Some(after_pkg.clone()),
                    });
                }
                break;
            }
            (None, None) => break,
        }
    }

    diff
}

/// Sort entries by location key and deduplicate equal keys keeping the last value
/// (matching `BTreeMap::from_iter` semantics) without cloning keys.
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
                    let name = before_pkg.name.clone();
                    diff.removed.push(RawPackageChange {
                        location,
                        name,
                        before: Some(before_pkg),
                        after: None,
                    });
                }
                Ordering::Greater => {
                    let (location, after_pkg) = after_iter.next().unwrap();
                    let name = after_pkg.name.clone();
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
                    if is_updated(&before_pkg, &after_pkg) {
                        let name = after_pkg.name.clone();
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
                    let name = before_pkg.name.clone();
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
                    let name = after_pkg.name.clone();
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
