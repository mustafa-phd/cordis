use std::path::{Component, Path, PathBuf};

use url::Url;

fn strip_specifier_query_and_fragment(specifier: &str) -> &str {
    let without_frag = specifier.split('#').next().unwrap_or(specifier);
    without_frag
        .split('?')
        .next()
        .unwrap_or(without_frag)
        .trim()
}

fn is_file_scheme(specifier: &str) -> bool {
    specifier.len() >= 5 && specifier[..5].eq_ignore_ascii_case("file:")
}

/// Validates a relative `.wasm` specifier against a configured `base_dir` before filesystem
/// canonicalization.
///
/// Rejects empty paths, NUL bytes, `file://` URLs, absolute paths, and any `..`, root, or
/// prefix path components.
fn validate_relative_wasm_specifier<'a>(
    specifier: &'a str,
    base_dir: &Path,
) -> Result<&'a Path, String> {
    let clean = strip_specifier_query_and_fragment(specifier);
    if clean.is_empty() || clean.contains('\0') {
        return Err(format!(
            "declarative wasm specifier `{specifier}` is invalid within base directory {}",
            base_dir.display()
        ));
    }
    if is_file_scheme(clean) {
        return Err(format!(
            "declarative wasm specifier `{specifier}` must not use a file:// URL when confined to base directory {}",
            base_dir.display()
        ));
    }

    let rel_path = Path::new(clean);
    if rel_path.is_absolute() {
        return Err(format!(
            "declarative wasm specifier `{specifier}` must be relative to base directory {}",
            base_dir.display()
        ));
    }

    let mut has_normal_component = false;
    for component in rel_path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(_) => {
                has_normal_component = true;
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "declarative wasm specifier `{specifier}` escapes base directory {}",
                    base_dir.display()
                ));
            }
        }
    }

    if !has_normal_component {
        return Err(format!(
            "declarative wasm specifier `{specifier}` does not reference a .wasm file within base directory {}",
            base_dir.display()
        ));
    }

    Ok(rel_path)
}

fn resolve_unconfined_wasm_path(specifier: &str) -> Result<PathBuf, String> {
    let clean = strip_specifier_query_and_fragment(specifier);
    if clean.starts_with("file://") {
        let parsed =
            Url::parse(clean).map_err(|err| format!("INVALID_WASM_URL: `{specifier}`: {err}"))?;
        return parsed.to_file_path().map_err(|()| {
            format!("INVALID_WASM_URL: `{specifier}` is not a valid local file path")
        });
    }
    Ok(PathBuf::from(clean))
}

fn verify_canonical_containment(
    specifier: &str,
    canonical_base: &Path,
    canonical_target: PathBuf,
) -> Result<PathBuf, String> {
    if !canonical_target.starts_with(canonical_base) || canonical_target == canonical_base {
        return Err(format!(
            "declarative wasm specifier `{specifier}` resolves to {} which escapes base directory {}",
            canonical_target.display(),
            canonical_base.display()
        ));
    }
    Ok(canonical_target)
}

/// Canonicalizes a configured `base_dir` synchronously once per validation batch.
pub(super) fn canonicalize_base_dir(base_dir: &Path) -> Result<PathBuf, String> {
    std::fs::canonicalize(base_dir).map_err(|err| {
        format!(
            "failed to canonicalize wasm base directory {}: {err}",
            base_dir.display()
        )
    })
}

/// Canonicalizes a configured `base_dir` asynchronously once per reload batch.
pub(super) async fn canonicalize_base_dir_async(base_dir: &Path) -> Result<PathBuf, String> {
    tokio::fs::canonicalize(base_dir).await.map_err(|err| {
        format!(
            "failed to canonicalize wasm base directory {}: {err}",
            base_dir.display()
        )
    })
}

/// Resolves a declarative `.wasm` specifier synchronously against an optional pre-canonicalized
/// `canonical_base` directory so callers canonicalize `base_dir` once per batch instead of once
/// per plugin.
pub(super) fn resolve_confined_wasm_path_with_canonical_base(
    specifier: &str,
    canonical_base: Option<&Path>,
) -> Result<PathBuf, String> {
    let Some(canonical_base) = canonical_base else {
        return resolve_unconfined_wasm_path(specifier);
    };
    let rel_path = validate_relative_wasm_specifier(specifier, canonical_base)?;
    let candidate = canonical_base.join(rel_path);
    let canonical_target = std::fs::canonicalize(&candidate).map_err(|err| {
        format!(
            "failed to canonicalize declarative wasm specifier `{specifier}` within {}: {err}",
            canonical_base.display()
        )
    })?;
    verify_canonical_containment(specifier, canonical_base, canonical_target)
}

/// Async version of [`resolve_confined_wasm_path_with_canonical_base`] using
/// `tokio::fs::canonicalize`.
pub(super) async fn resolve_confined_wasm_path_with_canonical_base_async(
    specifier: &str,
    canonical_base: Option<&Path>,
) -> Result<PathBuf, String> {
    let Some(canonical_base) = canonical_base else {
        return resolve_unconfined_wasm_path(specifier);
    };
    let rel_path = validate_relative_wasm_specifier(specifier, canonical_base)?;
    let candidate = canonical_base.join(rel_path);
    let canonical_target = tokio::fs::canonicalize(&candidate).await.map_err(|err| {
        format!(
            "failed to canonicalize declarative wasm specifier `{specifier}` within {}: {err}",
            canonical_base.display()
        )
    })?;
    verify_canonical_containment(specifier, canonical_base, canonical_target)
}

/// Resolves a declarative `.wasm` specifier synchronously.
///
/// When `base_dir` is `Some`, fails closed on `file://` URLs, absolute paths, `..` components,
/// canonicalization errors, broken symlinks, and symlink targets outside canonical `base_dir`.
/// When `base_dir` is `None` (e.g. `memory:///` configs), preserves existing unconfined resolution.
pub(super) fn resolve_confined_wasm_path(
    specifier: &str,
    base_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    let Some(base_dir) = base_dir else {
        return resolve_unconfined_wasm_path(specifier);
    };
    let _ = validate_relative_wasm_specifier(specifier, base_dir)?;
    let canonical_base = canonicalize_base_dir(base_dir)?;
    resolve_confined_wasm_path_with_canonical_base(specifier, Some(&canonical_base))
}

/// Async version of [`resolve_confined_wasm_path`] using `tokio::fs::canonicalize`.
pub(super) async fn resolve_confined_wasm_path_async(
    specifier: &str,
    base_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    let Some(base_dir) = base_dir else {
        return resolve_unconfined_wasm_path(specifier);
    };
    let _ = validate_relative_wasm_specifier(specifier, base_dir)?;
    let canonical_base = canonicalize_base_dir_async(base_dir).await?;
    resolve_confined_wasm_path_with_canonical_base_async(specifier, Some(&canonical_base)).await
}
