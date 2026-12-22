use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use tokio::io::AsyncReadExt;

use super::PackageManagerError;
use super::cargo_lock::DEFAULT_MAX_LOCKFILE_BYTES;

/// Standard filename for Cargo manifests.
pub const CARGO_TOML_FILENAME: &str = "Cargo.toml";

/// Default maximum `Cargo.toml` size allowed before reading (16 MiB).
pub const DEFAULT_MAX_MANIFEST_BYTES: u64 = DEFAULT_MAX_LOCKFILE_BYTES;

#[derive(Debug, Deserialize)]
struct CargoManifest {
    package: Option<PackageSection>,
    workspace: Option<WorkspaceSection>,
}

#[derive(Debug, Deserialize)]
struct PackageSection {
    name: String,
}

#[derive(Debug, Deserialize)]
struct WorkspaceSection {
    #[serde(default)]
    members: Vec<String>,
    #[serde(default)]
    exclude: Vec<String>,
}

/// Parse and validate a workspace-relative pattern string into path segments.
///
/// Rejects empty patterns, NUL bytes, backslashes, absolute paths, and `..` traversal segments.
fn parse_pattern_segments(
    raw: &str,
    workspace_root: &Path,
) -> Result<Vec<String>, PackageManagerError> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return Err(PackageManagerError::InvalidManifestPath(
            workspace_root.join(raw),
        ));
    }

    let path = Path::new(raw);
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir | Component::ParentDir => {
                return Err(PackageManagerError::InvalidManifestPath(
                    workspace_root.join(raw),
                ));
            }
            Component::CurDir | Component::Normal(_) => {}
        }
    }

    let mut segments = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(PackageManagerError::InvalidManifestPath(
                workspace_root.join(raw),
            ));
        }
        segments.push(seg.to_owned());
    }

    Ok(segments)
}

/// Match a single path segment against a wildcard pattern supporting `*` and `?` (no regex).
fn segment_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }

    pi == p.len()
}

/// Match a slice of path segments against pattern segments supporting `*`, `?`, and `**`.
fn segments_match(pattern: &[String], path: &[String]) -> bool {
    let plen = pattern.len();
    let tlen = path.len();
    let mut dp = vec![false; tlen + 1];
    dp[0] = true;

    for pat in pattern.iter().take(plen) {
        if pat == "**" {
            for idx in 1..=tlen {
                if dp[idx - 1] {
                    dp[idx] = true;
                }
            }
        } else {
            let mut next = vec![false; tlen + 1];
            for idx in 1..=tlen {
                if dp[idx - 1] && segment_matches(pat, &path[idx - 1]) {
                    next[idx] = true;
                }
            }
            dp = next;
        }
    }

    dp[tlen]
}

/// Check whether a candidate member path (in workspace-relative segments) is excluded by any pattern.
///
/// Matches either the full candidate path or any ancestor directory prefix (matching Cargo's
/// `[workspace].exclude` semantics where excluding a directory excludes everything beneath it).
fn is_excluded(candidate: &[String], excludes: &[Vec<String>]) -> bool {
    for excl in excludes {
        if excl.is_empty() {
            return true;
        }
        if segments_match(excl, candidate) {
            return true;
        }
        for prefix_len in 1..candidate.len() {
            if segments_match(excl, &candidate[..prefix_len]) {
                return true;
            }
        }
    }
    false
}

fn segment_has_glob(segment: &str) -> bool {
    segment.contains('*') || segment.contains('?')
}

/// Read and parse a single `Cargo.toml` file, enforcing canonical containment under `canonical_root`,
/// regular-file checks, and `max_bytes`.
async fn read_manifest_file(
    canonical_root: &Path,
    manifest_path: &Path,
    max_bytes: u64,
) -> Result<CargoManifest, PackageManagerError> {
    let symlink_meta = tokio::fs::symlink_metadata(manifest_path).await?;
    let is_symlink = symlink_meta.file_type().is_symlink();

    let canonical_manifest = match tokio::fs::canonicalize(manifest_path).await {
        Ok(path) => path,
        Err(_) if is_symlink => {
            return Err(PackageManagerError::InvalidManifestPath(
                manifest_path.to_path_buf(),
            ));
        }
        Err(err) => return Err(PackageManagerError::Io(err)),
    };

    if !canonical_manifest.starts_with(canonical_root) {
        return Err(PackageManagerError::InvalidManifestPath(
            manifest_path.to_path_buf(),
        ));
    }

    let meta = tokio::fs::metadata(&canonical_manifest).await?;
    if !meta.is_file() {
        return Err(PackageManagerError::InvalidManifestPath(
            manifest_path.to_path_buf(),
        ));
    }

    let reported_size = meta.len();
    if reported_size > max_bytes {
        return Err(PackageManagerError::ManifestTooLarge {
            path: manifest_path.to_path_buf(),
            size: reported_size,
            limit: max_bytes,
        });
    }

    let file = tokio::fs::File::open(&canonical_manifest).await?;
    let mut reader = file.take(max_bytes.saturating_add(1));
    let mut bytes = Vec::with_capacity(usize::try_from(reported_size).unwrap_or(0));
    reader.read_to_end(&mut bytes).await?;

    let actual_size = bytes.len() as u64;
    if actual_size > max_bytes {
        return Err(PackageManagerError::ManifestTooLarge {
            path: manifest_path.to_path_buf(),
            size: actual_size,
            limit: max_bytes,
        });
    }

    let raw = String::from_utf8(bytes).map_err(|err| PackageManagerError::ManifestParse {
        path: manifest_path.to_path_buf(),
        message: format!("invalid UTF-8: {err}"),
    })?;

    toml::from_str::<CargoManifest>(&raw).map_err(|err| PackageManagerError::ManifestParse {
        path: manifest_path.to_path_buf(),
        message: err.to_string(),
    })
}

/// Canonicalize a candidate directory and enforce containment within `canonical_root`.
async fn canonicalize_contained_dir(
    canonical_root: &Path,
    candidate_path: &Path,
) -> Result<Option<PathBuf>, PackageManagerError> {
    let symlink_meta = match tokio::fs::symlink_metadata(candidate_path).await {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(PackageManagerError::Io(err)),
    };
    let is_symlink = symlink_meta.file_type().is_symlink();

    let canonical_dir = match tokio::fs::canonicalize(candidate_path).await {
        Ok(path) => path,
        Err(_) if is_symlink => {
            return Err(PackageManagerError::InvalidManifestPath(
                candidate_path.to_path_buf(),
            ));
        }
        Err(err) => return Err(PackageManagerError::Io(err)),
    };

    if !canonical_dir.starts_with(canonical_root) {
        return Err(PackageManagerError::InvalidManifestPath(
            candidate_path.to_path_buf(),
        ));
    }

    let meta = tokio::fs::metadata(&canonical_dir).await?;
    if !meta.is_dir() {
        return Ok(None);
    }

    Ok(Some(canonical_dir))
}

/// Expand a single validated member pattern into `(relative_segments, canonical_dir)` pairs.
async fn expand_member_pattern(
    canonical_root: &Path,
    pattern: &[String],
    excludes: &[Vec<String>],
) -> Result<Vec<(Vec<String>, PathBuf, bool)>, PackageManagerError> {
    let has_glob = pattern.iter().any(|s| segment_has_glob(s));
    let mut results = Vec::new();

    if !has_glob {
        if is_excluded(pattern, excludes) {
            return Ok(results);
        }
        let mut candidate_path = canonical_root.to_path_buf();
        for seg in pattern {
            candidate_path.push(seg);
        }
        let Some(canonical_dir) =
            canonicalize_contained_dir(canonical_root, &candidate_path).await?
        else {
            return Err(PackageManagerError::InvalidManifestPath(candidate_path));
        };
        results.push((pattern.to_vec(), canonical_dir, false));
        return Ok(results);
    }

    // Iterative worklist: (current_rel_segments, current_canonical_dir, pattern_index)
    let mut worklist: Vec<(Vec<String>, PathBuf, usize)> =
        vec![(Vec::new(), canonical_root.to_path_buf(), 0)];
    let mut seen_states: HashSet<(PathBuf, usize)> = HashSet::new();

    while let Some((rel_segs, curr_dir, pat_idx)) = worklist.pop() {
        if !seen_states.insert((curr_dir.clone(), pat_idx)) {
            continue;
        }

        if pat_idx == pattern.len() {
            if !is_excluded(&rel_segs, excludes) {
                results.push((rel_segs, curr_dir, true));
            }
            continue;
        }

        let seg_pat = &pattern[pat_idx];
        if seg_pat == "**" {
            // Match zero directory segments.
            worklist.push((rel_segs.clone(), curr_dir.clone(), pat_idx + 1));

            // Match one or more directory segments.
            let children = list_sorted_entries(&curr_dir).await?;
            for (name, child_path) in children.into_iter().rev() {
                let mut next_rel = rel_segs.clone();
                next_rel.push(name);
                if is_excluded(&next_rel, excludes) {
                    continue;
                }
                if let Some(child_canonical) =
                    canonicalize_contained_dir(canonical_root, &child_path).await?
                {
                    worklist.push((next_rel, child_canonical, pat_idx));
                }
            }
        } else if segment_has_glob(seg_pat) {
            let children = list_sorted_entries(&curr_dir).await?;
            for (name, child_path) in children.into_iter().rev() {
                if !segment_matches(seg_pat, &name) {
                    continue;
                }
                let mut next_rel = rel_segs.clone();
                next_rel.push(name);
                if is_excluded(&next_rel, excludes) {
                    continue;
                }
                if let Some(child_canonical) =
                    canonicalize_contained_dir(canonical_root, &child_path).await?
                {
                    worklist.push((next_rel, child_canonical, pat_idx + 1));
                }
            }
        } else {
            let mut next_rel = rel_segs.clone();
            next_rel.push(seg_pat.clone());
            if is_excluded(&next_rel, excludes) {
                continue;
            }
            let child_path = curr_dir.join(seg_pat);
            if let Some(child_canonical) =
                canonicalize_contained_dir(canonical_root, &child_path).await?
            {
                worklist.push((next_rel, child_canonical, pat_idx + 1));
            }
        }
    }

    Ok(results)
}

async fn list_sorted_entries(dir: &Path) -> Result<Vec<(String, PathBuf)>, PackageManagerError> {
    let mut read_dir = match tokio::fs::read_dir(dir).await {
        Ok(rd) => rd,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(PackageManagerError::Io(err)),
    };

    let mut entries = Vec::new();
    while let Some(entry) = read_dir.next_entry().await? {
        if let Some(name) = entry.file_name().to_str() {
            entries.push((name.to_owned(), entry.path()));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
}

/// Load `<workspace_root>/Cargo.toml` and all resolved workspace member manifests using
/// [`DEFAULT_MAX_MANIFEST_BYTES`] and `timeout`, returning a map from `[package].name`
/// to each crate's canonical directory path on disk.
///
/// Returns `Ok(None)` if `Cargo.toml` does not exist at `workspace_root`.
pub async fn load_workspace_manifests(
    workspace_root: impl AsRef<Path>,
    timeout: Duration,
) -> Result<Option<BTreeMap<String, PathBuf>>, PackageManagerError> {
    load_workspace_manifests_with_limit(workspace_root, timeout, DEFAULT_MAX_MANIFEST_BYTES).await
}

/// Load `<workspace_root>/Cargo.toml` and all resolved workspace member manifests, enforcing
/// `timeout`, canonical root containment, and a strict maximum byte size `max_bytes` per manifest.
///
/// Returns `Ok(None)` if `Cargo.toml` does not exist at `workspace_root`.
pub async fn load_workspace_manifests_with_limit(
    workspace_root: impl AsRef<Path>,
    timeout: Duration,
    max_bytes: u64,
) -> Result<Option<BTreeMap<String, PathBuf>>, PackageManagerError> {
    let root_ref = workspace_root.as_ref();
    let canonical_root = tokio::fs::canonicalize(root_ref).await?;
    let root_meta = tokio::fs::metadata(&canonical_root).await?;
    if !root_meta.is_dir() {
        return Err(PackageManagerError::InvalidRoot(root_ref.to_path_buf()));
    }

    let root_manifest_path = canonical_root.join(CARGO_TOML_FILENAME);
    match tokio::fs::symlink_metadata(&root_manifest_path).await {
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(PackageManagerError::Io(err)),
    }

    if timeout.is_zero() {
        return Err(PackageManagerError::Timeout(timeout));
    }

    let canonical_root_for_task = canonical_root.clone();
    let root_manifest_for_task = root_manifest_path.clone();

    let members = tokio::time::timeout(timeout, async move {
        let root_manifest =
            read_manifest_file(&canonical_root_for_task, &root_manifest_for_task, max_bytes)
                .await?;

        let mut package_dirs: BTreeMap<String, PathBuf> = BTreeMap::new();
        if let Some(pkg) = root_manifest.package {
            package_dirs.insert(pkg.name, canonical_root_for_task.clone());
        }

        if let Some(workspace) = root_manifest.workspace {
            let mut excludes = Vec::with_capacity(workspace.exclude.len());
            for excl in &workspace.exclude {
                excludes.push(parse_pattern_segments(excl, &canonical_root_for_task)?);
            }

            let mut member_dirs: BTreeSet<(PathBuf, bool)> = BTreeSet::new();
            for member_pat in &workspace.members {
                let parsed = parse_pattern_segments(member_pat, &canonical_root_for_task)?;
                let expanded =
                    expand_member_pattern(&canonical_root_for_task, &parsed, &excludes).await?;
                for (_rel, dir, from_glob) in expanded {
                    member_dirs.insert((dir, from_glob));
                }
            }

            let mut visited_dirs: HashSet<PathBuf> = HashSet::new();
            visited_dirs.insert(canonical_root_for_task.clone());

            for (member_dir, from_glob) in member_dirs {
                if !visited_dirs.insert(member_dir.clone()) {
                    continue;
                }

                let member_manifest_path = member_dir.join(CARGO_TOML_FILENAME);
                match tokio::fs::symlink_metadata(&member_manifest_path).await {
                    Ok(_) => {}
                    Err(err) if err.kind() == ErrorKind::NotFound && from_glob => continue,
                    Err(err) if err.kind() == ErrorKind::NotFound => {
                        return Err(PackageManagerError::InvalidManifestPath(
                            member_manifest_path,
                        ));
                    }
                    Err(err) => return Err(PackageManagerError::Io(err)),
                }

                let member_manifest =
                    read_manifest_file(&canonical_root_for_task, &member_manifest_path, max_bytes)
                        .await?;

                if let Some(pkg) = member_manifest.package {
                    package_dirs.insert(pkg.name, member_dir);
                }
            }
        }

        Ok::<BTreeMap<String, PathBuf>, PackageManagerError>(package_dirs)
    })
    .await
    .map_err(|_| PackageManagerError::Timeout(timeout))??;

    Ok(Some(members))
}
