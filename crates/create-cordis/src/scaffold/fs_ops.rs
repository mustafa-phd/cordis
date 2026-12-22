use std::io;
use std::path::{Path, PathBuf};

use crate::templates::{
    BuiltinTemplate, render_template_contents, to_valid_cargo_name, validate_template_rel_path,
};

#[doc(hidden)]
pub enum TargetState {
    NotFound,
    EmptyDir,
    NonEmptyDir,
    File,
}

fn is_git_entry(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .is_some_and(|s| s.eq_ignore_ascii_case(".git"))
}

pub(super) fn inspect_target(root_dir: &Path, project: &str) -> Result<TargetState, String> {
    match std::fs::symlink_metadata(root_dir) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(TargetState::NotFound),
        Err(err) => Err(format!("failed to access target \"{project}\": {err}")),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to scaffold into symlink target \"{project}\""
                ));
            }
            if meta.is_dir() {
                for entry_res in std::fs::read_dir(root_dir)
                    .map_err(|e| format!("failed to read target directory \"{project}\": {e}"))?
                {
                    let entry = entry_res.map_err(|e| {
                        format!("failed to read target directory \"{project}\": {e}")
                    })?;
                    if !is_git_entry(&entry.file_name()) {
                        return Ok(TargetState::NonEmptyDir);
                    }
                }
                Ok(TargetState::EmptyDir)
            } else {
                Ok(TargetState::File)
            }
        }
    }
}

#[doc(hidden)]
pub fn ensure_safe_overwrite_target(
    root_dir: &Path,
    cwd: &Path,
    project: &str,
) -> Result<(), String> {
    let canonical_root = std::fs::canonicalize(root_dir).map_err(|err| {
        format!("refusing to overwrite target \"{project}\": failed to resolve target path: {err}")
    })?;
    let canonical_cwd = std::fs::canonicalize(cwd).map_err(|err| {
        format!(
            "refusing to overwrite target \"{project}\": failed to resolve current working directory: {err}"
        )
    })?;
    if canonical_cwd.starts_with(&canonical_root) {
        return Err(format!(
            "refusing to overwrite current working directory or ancestor directory \"{project}\" ({})",
            canonical_root.display()
        ));
    }
    Ok(())
}

#[doc(hidden)]
pub fn prepare_dir(
    root_dir: &Path,
    cwd: &Path,
    project: &str,
    target_state: &TargetState,
) -> Result<(), String> {
    prepare_dir_for_scaffold(root_dir, cwd, project, target_state, false)
}

pub(super) fn prepare_dir_for_scaffold(
    root_dir: &Path,
    cwd: &Path,
    project: &str,
    target_state: &TargetState,
    ignore_existing: bool,
) -> Result<(), String> {
    match target_state {
        TargetState::NotFound => {
            std::fs::create_dir_all(root_dir)
                .map_err(|e| format!("failed to create directory \"{project}\": {e}"))?;
        }
        TargetState::EmptyDir => {}
        TargetState::NonEmptyDir => {
            if ignore_existing {
                return Ok(());
            }
            ensure_safe_overwrite_target(root_dir, cwd, project)?;
            for entry_res in std::fs::read_dir(root_dir)
                .map_err(|e| format!("failed to read target directory \"{project}\": {e}"))?
            {
                let entry = entry_res
                    .map_err(|e| format!("failed to read target directory \"{project}\": {e}"))?;
                if is_git_entry(&entry.file_name()) {
                    continue;
                }
                let path = entry.path();
                let file_type = entry
                    .file_type()
                    .map_err(|e| format!("failed to inspect \"{}\": {e}", path.display()))?;
                if file_type.is_dir() && !file_type.is_symlink() {
                    std::fs::remove_dir_all(&path)
                        .map_err(|e| format!("failed to remove \"{}\": {e}", path.display()))?;
                } else {
                    std::fs::remove_file(&path)
                        .map_err(|e| format!("failed to remove \"{}\": {e}", path.display()))?;
                }
            }
        }
        TargetState::File => {
            if ignore_existing {
                return Err(format!(
                    "target \"{project}\" is not a directory. Cannot use --ignore-existing on a file; pass --forced to overwrite."
                ));
            }
            std::fs::remove_file(root_dir)
                .map_err(|e| format!("failed to remove \"{project}\": {e}"))?;
            std::fs::create_dir_all(root_dir)
                .map_err(|e| format!("failed to create directory \"{project}\": {e}"))?;
        }
    }
    Ok(())
}

fn create_dir_all_checked(
    dest: &Path,
    dir: &Path,
    created_dirs: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let rel = dir
        .strip_prefix(dest)
        .map_err(|_| format!("path \"{}\" escapes target directory", dir.display()))?;
    let mut cur = dest.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match std::fs::symlink_metadata(&cur) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                std::fs::create_dir(&cur).map_err(|e| e.to_string())?;
                created_dirs.push(cur.clone());
            }
            Err(err) => return Err(err.to_string()),
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing to write through symlinked directory \"{}\"",
                        cur.display()
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "expected directory at \"{}\" but found non-directory",
                        cur.display()
                    ));
                }
            }
        }
    }
    Ok(())
}

fn cleanup_partial_writes(created_files: &[PathBuf], created_dirs: &[PathBuf]) {
    for file in created_files.iter().rev() {
        let _ = std::fs::remove_file(file);
    }
    for dir in created_dirs.iter().rev() {
        let _ = std::fs::remove_dir(dir);
    }
}

#[doc(hidden)]
pub fn write_template_files(
    root_dir: &Path,
    project: &str,
    tpl: BuiltinTemplate,
) -> Result<(), String> {
    write_template_files_for_scaffold(root_dir, project, tpl, false)
}

pub(super) fn write_template_files_for_scaffold(
    root_dir: &Path,
    project: &str,
    tpl: BuiltinTemplate,
    ignore_existing: bool,
) -> Result<(), String> {
    let cargo_name = to_valid_cargo_name(project);
    let crate_ident = cargo_name.replace('-', "_");
    let mut created_files = Vec::new();
    let mut created_dirs = Vec::new();

    let result = (|| -> Result<(), String> {
        for file in tpl.files() {
            let rel = validate_template_rel_path(file.path)?;
            let target = root_dir.join(&rel);
            if let Some(parent) = target.parent() {
                create_dir_all_checked(root_dir, parent, &mut created_dirs)?;
            }
            match std::fs::symlink_metadata(&target) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(format!(
                            "refusing to overwrite symlink at \"{}\"",
                            target.display()
                        ));
                    }
                    if ignore_existing {
                        if meta.is_file() {
                            continue;
                        }
                        return Err(format!(
                            "expected file at \"{}\" but found non-file",
                            target.display()
                        ));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(format!("failed to inspect \"{}\": {err}", target.display()));
                }
            }
            let rendered = render_template_contents(file.contents, &cargo_name, &crate_ident);
            std::fs::write(&target, rendered).map_err(|e| e.to_string())?;
            created_files.push(target);
        }
        Ok(())
    })();

    if result.is_err() {
        cleanup_partial_writes(&created_files, &created_dirs);
    }
    result
}

pub(super) fn scaffold_builtin_template(
    root_dir: &Path,
    project: &str,
    tpl: BuiltinTemplate,
    ignore_existing: bool,
) -> Result<(), String> {
    println!("  Scaffolding {} project in {project} ...", tpl.name());
    write_template_files_for_scaffold(root_dir, project, tpl, ignore_existing)?;
    println!("  Done.\n");
    Ok(())
}
