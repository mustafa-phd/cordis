use std::path::{Component, Path, PathBuf};

use url::Url;

use super::types::strip_query_and_fragment;

fn validate_relative_wasm_specifier<'a>(
    specifier: &'a str,
    base_dir: &Path,
) -> Result<&'a Path, String> {
    let clean = strip_query_and_fragment(specifier);
    let base = base_dir.display();
    if clean.is_empty() || clean.contains('\0') {
        return Err(format!(
            "declarative wasm specifier `{specifier}` is invalid within base directory {base}"
        ));
    }
    if clean.len() >= 5 && clean[..5].eq_ignore_ascii_case("file:") {
        return Err(format!(
            "declarative wasm specifier `{specifier}` must not use a file:// URL when confined to base directory {base}"
        ));
    }
    let rel_path = Path::new(clean);
    if rel_path.is_absolute() {
        return Err(format!(
            "declarative wasm specifier `{specifier}` must be relative to base directory {base}"
        ));
    }
    let mut has_normal = false;
    for component in rel_path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(_) => has_normal = true,
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "declarative wasm specifier `{specifier}` escapes base directory {base}"
                ));
            }
        }
    }
    if !has_normal {
        return Err(format!(
            "declarative wasm specifier `{specifier}` does not reference a .wasm file within base directory {base}"
        ));
    }
    Ok(rel_path)
}

fn resolve_unconfined_wasm_path(specifier: &str) -> Result<PathBuf, String> {
    let clean = strip_query_and_fragment(specifier);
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

fn canon_base_err(base_dir: &Path, err: std::io::Error) -> String {
    format!(
        "failed to canonicalize wasm base directory {}: {err}",
        base_dir.display()
    )
}

fn canon_target_err(specifier: &str, canonical_base: &Path, err: std::io::Error) -> String {
    format!(
        "failed to canonicalize declarative wasm specifier `{specifier}` within {}: {err}",
        canonical_base.display()
    )
}

pub(super) fn canonicalize_base_dir(base_dir: &Path) -> Result<PathBuf, String> {
    std::fs::canonicalize(base_dir).map_err(|e| canon_base_err(base_dir, e))
}

pub(super) async fn canonicalize_base_dir_async(base_dir: &Path) -> Result<PathBuf, String> {
    tokio::fs::canonicalize(base_dir)
        .await
        .map_err(|e| canon_base_err(base_dir, e))
}

pub(super) fn resolve_confined_wasm_path_with_canonical_base(
    specifier: &str,
    canonical_base: Option<&Path>,
) -> Result<PathBuf, String> {
    let Some(base) = canonical_base else {
        return resolve_unconfined_wasm_path(specifier);
    };
    let rel = validate_relative_wasm_specifier(specifier, base)?;
    let target =
        std::fs::canonicalize(base.join(rel)).map_err(|e| canon_target_err(specifier, base, e))?;
    verify_canonical_containment(specifier, base, target)
}

pub(super) async fn resolve_confined_wasm_path_with_canonical_base_async(
    specifier: &str,
    canonical_base: Option<&Path>,
) -> Result<PathBuf, String> {
    let Some(base) = canonical_base else {
        return resolve_unconfined_wasm_path(specifier);
    };
    let rel = validate_relative_wasm_specifier(specifier, base)?;
    let target = tokio::fs::canonicalize(base.join(rel))
        .await
        .map_err(|e| canon_target_err(specifier, base, e))?;
    verify_canonical_containment(specifier, base, target)
}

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
