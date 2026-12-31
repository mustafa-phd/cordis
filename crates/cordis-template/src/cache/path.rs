use crate::error::TemplateError;
use cordis_core::FastMap;
use cordis_integrity::Blake3Hash;
use std::{
  borrow::Cow,
  path::{Component as PathComp, Path, PathBuf},
  sync::Arc,
};

pub(super) fn record_hash_path(map: &mut FastMap<Blake3Hash, Option<Arc<Path>>>, hash: Blake3Hash, path: &Arc<Path>) {
  map.entry(hash).and_modify(|s| *s = s.take().filter(|p| p.as_ref() == path.as_ref())).or_insert_with(|| Some(Arc::clone(path)));
}

#[inline]
pub(super) fn normalize_path_cow(path: &Path) -> Cow<'_, Path> {
  let b = path.as_os_str().as_encoded_bytes();
  let needs_norm = !b.is_empty()
    && (b == b"." || (b.len() > 1 && b[b.len() - 1] == b'/') || b.starts_with(b"./") || b.windows(2).any(|w| w[0] == b'/' && (w[1] == b'/' || w[1] == b'.')) || (cfg!(windows) && b.contains(&b'\\')));
  if needs_norm { Cow::Owned(normalize_path(path)) } else { Cow::Borrowed(path) }
}

pub(crate) fn normalize_path(path: &Path) -> PathBuf {
  let mut out = PathBuf::new();
  path.components().for_each(|c| match c {
    PathComp::CurDir => {}
    PathComp::ParentDir if matches!(out.components().next_back(), Some(PathComp::Normal(_))) => _ = out.pop(),
    PathComp::ParentDir if out.is_absolute() => {}
    other => out.push(other.as_os_str()),
  });
  out
}

fn check_confined_rel<'a>(raw: &'a str, ns: &Path, label: &str) -> Result<&'a str, TemplateError> {
  (!raw.starts_with(['/', '\\']) && !raw.contains(['\\', '\0'])).then_some(raw).ok_or_else(|| TemplateError::Cache(format!("{label} `{raw}` is not allowed within namespace `{}`", ns.display())))
}

pub(crate) fn resolve_scoped_path(raw_path: &str, ns: &str, ns_path: PathBuf) -> Result<(PathBuf, Option<PathBuf>), TemplateError> {
  check_confined_rel(raw_path, &ns_path, "template path")?;
  Path::new(raw_path)
    .components()
    .all(|c| matches!(c, PathComp::CurDir | PathComp::Normal(_)))
    .then_some(())
    .ok_or_else(|| TemplateError::Cache(format!("template path `{raw_path}` escapes namespace `{ns}`")))?;
  let joined = normalize_path(&ns_path.join(raw_path));
  (joined != ns_path).then_some((joined, Some(ns_path))).ok_or_else(|| TemplateError::Cache(format!("template path `{raw_path}` is empty within namespace `{ns}`")))
}

pub(super) fn resolve_rel_path(cur_path: &Path, spec: &str) -> Option<PathBuf> {
  (spec.starts_with("./") || spec.starts_with("../")).then(|| normalize_path(&cur_path.parent().unwrap_or(Path::new("")).join(spec))).filter(|p| !p.as_os_str().is_empty())
}

pub(super) fn resolve_import_path(cur_path: &Path, spec: &str, namespace: Option<&Path>) -> Result<Option<PathBuf>, TemplateError> {
  let Some(ns) = namespace else { return Ok(resolve_rel_path(cur_path, spec)) };
  check_confined_rel(spec, ns, "template import")?;
  if !spec.starts_with("./") && !spec.starts_with("../") && !matches!(spec, "." | "..") {
    return Ok(None);
  }
  let dep_path = normalize_path(&cur_path.parent().unwrap_or(Path::new("")).join(spec));
  (dep_path.starts_with(ns) && dep_path != ns).then_some(Some(dep_path)).ok_or_else(|| TemplateError::Cache(format!("template import `{spec}` escapes namespace `{}`", ns.display())))
}
