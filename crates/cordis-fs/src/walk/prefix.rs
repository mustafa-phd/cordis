use url::Url;

use crate::error::{FsError, FsResult};
use crate::path::is_hierarchical;

pub(super) fn ensure_dir_url(mut url: Url) -> Url {
    if is_hierarchical(&url) && !url.path().ends_with('/') {
        let mut path = url.path().to_owned();
        path.push('/');
        url.set_path(&path);
    }
    url
}

pub(super) fn normalize_glob_pattern(raw: &str, root: &Url) -> FsResult<String> {
    if raw.is_empty() || raw.starts_with('/') {
        return Err(FsError::invalid_path(
            Some(root.clone()),
            format!("invalid glob pattern {raw:?}"),
        ));
    }
    let mut segments: Vec<&str> = Vec::new();
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            if segments.pop().is_none() {
                return Err(FsError::invalid_path(
                    Some(root.clone()),
                    format!("glob pattern {raw:?} escapes root directory"),
                ));
            }
        } else {
            segments.push(segment);
        }
    }
    if segments.is_empty() {
        return Err(FsError::invalid_path(
            Some(root.clone()),
            format!("invalid glob pattern {raw:?}"),
        ));
    }
    Ok(segments.join("/"))
}

fn has_glob_meta(segment: &str) -> bool {
    let mut chars = segment.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let _ = chars.next();
            continue;
        }
        if matches!(c, '*' | '?' | '[' | '{' | '}') {
            return true;
        }
    }
    false
}

fn unescape_glob(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    let mut chars = segment.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Extract the leading static directory segments before the first glob metacharacter.
///
/// If the entire pattern is static (e.g. `"src/lib.rs"`), the final segment is omitted so
/// traversal starts in its parent directory (`["src"]`) rather than calling `readdir` on a file.
pub(super) fn static_dir_prefix(pattern: &str) -> Vec<String> {
    let parts: Vec<&str> = pattern.split('/').collect();
    let mut prefix = Vec::new();
    let mut hit_meta = false;
    for seg in &parts {
        if has_glob_meta(seg) {
            hit_meta = true;
            break;
        }
        prefix.push(unescape_glob(seg));
    }
    if !hit_meta && !prefix.is_empty() {
        prefix.pop();
    }
    prefix
}

/// Compute the longest common segment prefix shared by all static prefixes.
pub(super) fn common_prefix(prefixes: &[Vec<String>]) -> Vec<String> {
    let Some(first) = prefixes.first() else {
        return Vec::new();
    };
    let mut len = first.len();
    for p in &prefixes[1..] {
        len = len.min(p.len());
        for i in 0..len {
            if first[i] != p[i] {
                len = i;
                break;
            }
        }
        if len == 0 {
            break;
        }
    }
    first[..len].to_vec()
}

/// Returns `true` if a directory at `dir_rel` could possibly contain matches for any pattern
/// with the given static directory prefixes.
pub(super) fn dir_matches_any_prefix(dir_rel: &str, prefixes: &[Vec<String>]) -> bool {
    if prefixes.is_empty() {
        return true;
    }
    for prefix in prefixes {
        if prefix.is_empty() {
            return true;
        }
        let mut matches = true;
        for (dir_seg, pre_seg) in dir_rel.split('/').zip(prefix.iter()) {
            if dir_seg != pre_seg {
                matches = false;
                break;
            }
        }
        if matches {
            return true;
        }
    }
    false
}
