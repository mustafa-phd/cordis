//! Typed `serde` models and binary `postcard` wire endpoints for `cordis-package-manager`.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};

use crate::state::{PackageState, RawPackageChange, RawStateDiff};

/// Positional wire representation of [`PackageState`] compatible with binary `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WirePackageState {
    pub name: String,
    pub version: Option<String>,
    pub resolution: String,
    pub local: bool,
    pub realpath: String,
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

#[doc(hidden)]
pub fn decode_exact<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, postcard::Error> {
    let (value, trailing) = postcard::take_from_bytes(bytes)?;
    if !trailing.is_empty() {
        return Err(postcard::Error::DeserializeBadEncoding);
    }
    Ok(value)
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
                    let name = before_pkg.name;
                    diff.removed.push(WirePackageChangeRef {
                        location,
                        name,
                        before: Some(before_pkg),
                        after: None,
                    });
                }
                Ordering::Greater => {
                    let (location, after_pkg) = after_iter.next().unwrap();
                    let name = after_pkg.name;
                    diff.added.push(WirePackageChangeRef {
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
                        let name = after_pkg.name;
                        diff.updated.push(WirePackageChangeRef {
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
                    let name = before_pkg.name;
                    diff.removed.push(WirePackageChangeRef {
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
                    let name = after_pkg.name;
                    diff.added.push(WirePackageChangeRef {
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

    postcard::to_allocvec(&diff)
}
