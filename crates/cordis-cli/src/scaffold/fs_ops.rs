use super::ScaffoldRes;
use super::templates::{BuiltinTemplate, TemplateFile};
use crate::ensure;
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};

#[doc(hidden)]
pub enum TargetState {
  NotFound,
  EmptyDir,
  NonEmptyDir,
  File,
}

pub fn to_valid_cargo_name(name: &str) -> String {
  let mut out = String::with_capacity(name.len());
  name
    .trim()
    .bytes()
    .map(|b| b.to_ascii_lowercase())
    .for_each(|b| if b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' { out.push(b as char) } else { _ = (!out.is_empty() && !out.ends_with('-')).then(|| out.push('-')) });
  match out.trim_matches(['-', '_']) {
    "" => "cordis-app".into(),
    t if t.as_bytes()[0].is_ascii_digit() => format!("cordis-{t}"),
    t => t.into(),
  }
}

pub fn validate_template_rel_path(p: &str) -> Result<PathBuf, String> {
  let (err, path) = (|| format!("unsafe template path \"{p}\""), Path::new(p));
  ensure(!(p.is_empty() || p.contains('\\') || p.chars().any(char::is_control) || cordis_fs::has_traversal_or_abs(path)), err)?;
  let mut clean = PathBuf::new();
  for c in path.components() {
    if let Component::Normal(s) = c {
      ensure(!s.eq_ignore_ascii_case(".git"), err)?;
      clean.push(s);
    }
  }
  (!clean.as_os_str().is_empty()).then_some(clean).ok_or_else(err)
}

pub(super) fn is_nofollow_symlink_err(e: &std::io::Error) -> bool {
  cordis_integrity::fs_confinement::is_eloop(e) || (e.kind() == std::io::ErrorKind::InvalidInput && e.to_string().contains("symlink"))
}

pub(super) fn probe_target_state(path: &Path) -> ScaffoldRes<TargetState> {
  use TargetState::*;
  match cordis_integrity::fs_confinement::open_path_nofollow(path) {
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(NotFound),
    Err(e) if is_nofollow_symlink_err(&e) => Err("refusing symlink target".into()),
    Err(e) => Err(e.into()),
    Ok(cordis_integrity::fs_confinement::PathTarget::Dir(dir)) => {
      if dir.entries()?.any(|e| !e.is_ok_and(|e| e.file_name().eq_ignore_ascii_case(".git"))) {
        Ok(NonEmptyDir)
      } else {
        Ok(EmptyDir)
      }
    }
    Ok(cordis_integrity::fs_confinement::PathTarget::File(_)) => Ok(File),
  }
}

#[doc(hidden)]
pub fn ensure_safe_overwrite_target(root: &Path, cwd: &Path, proj: &str) -> Result<(), String> {
  match cordis_fs::canonicalize_confined(root, cwd, true) {
    Ok(_) => Err(format!("refusing ancestor directory \"{proj}\"")),
    Err(cordis_fs::ConfineError::Escapes) => Ok(()),
    Err(cordis_fs::ConfineError::BaseIo(e) | cordis_fs::ConfineError::TargetIo(e)) => Err(e.to_string()),
  }
}

#[doc(hidden)]
pub fn prepare_dir(r: &Path, cwd: &Path, p: &str, st: &TargetState, ign: bool) -> Result<(), String> {
  use cordis_integrity::fs_confinement::{SafeOpenOptions, create_dir_all_nofollow, open_leaf_nofollow_in_dir, step_or_create_dir};
  (|| -> ScaffoldRes {
    match st {
      TargetState::NotFound => _ = create_dir_all_nofollow(r, true)?,
      TargetState::File => {
        let parent = r.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        let leaf = r.file_name().ok_or("invalid scaffold target path")?;
        let parent_dir = cordis_fs::open_dir_leaf_nofollow(parent)?;
        let _ = open_leaf_nofollow_in_dir(&parent_dir, leaf, SafeOpenOptions::read_only())?;
        parent_dir.remove_file(leaf)?;
        let _ = step_or_create_dir(&parent_dir, leaf, Some(None))?;
      }
      TargetState::NonEmptyDir if !ign => {
        ensure_safe_overwrite_target(r, cwd, p)?;
        let root_dir = cordis_fs::open_dir_leaf_nofollow(r)?;
        for e in root_dir.entries()? {
          let e = e?;
          let name = e.file_name();
          if !name.eq_ignore_ascii_case(".git") {
            let ft = e.file_type()?;
            if ft.is_dir() && !ft.is_symlink() {
              root_dir.remove_dir_all(&name)?;
            } else {
              root_dir.remove_file(&name)?;
            }
          }
        }
      }
      _ => {}
    }
    Ok(())
  })()
  .map_err(|e| e.to_string())
}

#[doc(hidden)]
pub fn write_template_files(root: &Path, proj: &str, tpl: BuiltinTemplate, ign: bool) -> Result<(), String> {
  write_resolved_template_files(root, proj, tpl.files(), ign)
}

pub(super) fn write_resolved_template_files(root: &Path, proj: &str, files: &[TemplateFile], ign: bool) -> Result<(), String> {
  write_template_entries(root, proj, files.iter().map(|f| (f.path, f.contents.as_bytes(), true)), ign)
}

pub(super) fn write_template_entries<'a>(root: &Path, proj: &str, entries: impl Iterator<Item = (&'a str, &'a [u8], bool)>, ign: bool) -> Result<(), String> {
  use cordis_integrity::fs_confinement::{SafeOpenOptions, create_temp_file, is_eloop, open_leaf_nofollow_in_dir, step_or_create_dir_status};
  use std::sync::atomic::{AtomicU64, Ordering};
  static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(0);
  let root_dir = cordis_fs::open_dir_leaf_nofollow(root).map_err(|e| if is_eloop(&e) { "refusing symlink target".to_owned() } else { e.to_string() })?;
  let mut log: Vec<(PathBuf, bool)> = Vec::new();
  let res = (|| -> ScaffoldRes {
    let cargo = to_valid_cargo_name(proj);
    let id = cargo.replace('-', "_");
    for (path, raw_bytes, render_text) in entries {
      let rel = validate_template_rel_path(path)?;
      let mut cur_dir = root_dir.try_clone()?;
      let mut cur_rel = PathBuf::new();
      for c in rel.parent().into_iter().flat_map(Path::components) {
        if let Component::Normal(comp) = c {
          cur_rel.push(comp);
          let (next_dir, created) = step_or_create_dir_status(&cur_dir, comp, Some(None)).map_err(|e| -> Box<dyn std::error::Error> {
            if is_eloop(&e) {
              "refusing symlinked directory".into()
            } else if e.kind() == std::io::ErrorKind::NotADirectory || e.kind() == std::io::ErrorKind::AlreadyExists {
              "expected directory".into()
            } else {
              e.into()
            }
          })?;
          if created {
            log.push((cur_rel.clone(), true));
          }
          cur_dir = next_dir;
        }
      }
      let leaf = rel.file_name().ok_or("invalid template file path")?;
      let rendered_owned = if render_text { std::str::from_utf8(raw_bytes).ok().map(|s| s.replace("{{project_name}}", &cargo).replace("{{crate_name}}", &id).into_bytes()) } else { None };
      let out_bytes = rendered_owned.as_deref().unwrap_or(raw_bytes);
      match open_leaf_nofollow_in_dir(&cur_dir, leaf, SafeOpenOptions::write_create_new()) {
        Ok(mut file) => {
          file.write_all(out_bytes)?;
          log.push((rel, false));
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => match open_leaf_nofollow_in_dir(&cur_dir, leaf, SafeOpenOptions::read_only()) {
          Ok(_) if ign => continue,
          Ok(_) => {
            let pid = std::process::id();
            let (mut tmp, guard) = create_temp_file(&cur_dir, 16, Some(0o644), true, || format!(".cordis-tpl-{pid}-{}", NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed)))?;
            tmp.write_all(out_bytes)?;
            drop(tmp);
            guard.commit(leaf, false)?;
            log.push((rel, false));
          }
          Err(err) => {
            if is_eloop(&err) || cur_dir.symlink_metadata(leaf).is_ok_and(|m| m.file_type().is_symlink()) {
              return Err("refusing symlink".into());
            }
            if ign {
              return Err("expected file".into());
            }
            return Err(err.into());
          }
        },
        Err(e) => return Err(if is_eloop(&e) { "refusing symlink".into() } else { e.into() }),
      }
    }
    Ok(())
  })();
  if res.is_err() {
    for (rel, is_dir) in log.iter().rev() {
      let _ = if *is_dir { root_dir.remove_dir(rel) } else { root_dir.remove_file(rel) };
    }
  }
  res.map_err(|e| e.to_string())
}
