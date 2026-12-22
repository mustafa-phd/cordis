use std::io::{self, BufRead, Write};
use std::path::Path;

use crate::args::{CreateArgs, ScaffoldOptions, format_help, try_parse_args};
use crate::templates::{BuiltinTemplate, validate_template_rel_path};

use super::fs_ops::{
    TargetState, ensure_safe_overwrite_target, inspect_target, prepare_dir_for_scaffold,
    scaffold_builtin_template,
};
use super::git::{init_git, missing_git_error, supports_git, validate_git_if_requested};
use super::next_steps::print_next_steps;
use super::prompts::{confirm, get_project_name, resolve_template};

pub(super) enum StepError {
    Cancelled,
    Failed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NonEmptyAction {
    Cancel,
    Overwrite,
    IgnoreExisting,
}

/// Runs the `create-cordis` CLI against `raw_args` in `cwd`, returning the process exit code.
pub fn run_scaffold(options: ScaffoldOptions, raw_args: &[String], cwd: &Path) -> i32 {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    run_scaffold_with_reader(options, raw_args, cwd, &mut reader)
}

/// Runs the scaffolder with pre-parsed [`CreateArgs`] in `cwd`, returning the process exit code.
pub fn run_scaffold_with_args(options: ScaffoldOptions, args: CreateArgs, cwd: &Path) -> i32 {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    run_scaffold_with_args_and_reader(options, args, cwd, &mut reader)
}

#[doc(hidden)]
pub fn run_scaffold_with_reader<R: BufRead>(
    options: ScaffoldOptions,
    raw_args: &[String],
    cwd: &Path,
    reader: &mut R,
) -> i32 {
    let args = match try_parse_args(raw_args) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("error {err}");
            eprintln!("For more information, try '--help'.");
            return 1;
        }
    };
    run_scaffold_with_args_and_reader(options, args, cwd, reader)
}

pub(crate) fn run_scaffold_with_args_and_reader<R: BufRead>(
    options: ScaffoldOptions,
    args: CreateArgs,
    cwd: &Path,
    reader: &mut R,
) -> i32 {
    if args.help {
        println!("{}", format_help(Some(&options.name)));
        return 0;
    }
    if args.version {
        println!("{}", options.version);
        return 0;
    }
    if args.forced && args.ignore_existing {
        eprintln!("error cannot use --forced and --ignore-existing together");
        return 1;
    }

    println!();
    println!("  create {}  v{}", options.name, options.version);
    println!();

    // Resolve all required inputs and interactive prompts BEFORE touching the target directory.
    let name = match get_project_name(&args, &options, reader) {
        Ok(n) => n,
        Err(StepError::Cancelled) => return 0,
        Err(StepError::Failed(msg)) => {
            eprintln!("error {msg}");
            return 1;
        }
    };

    if name.is_empty() || name.bytes().any(|b| b == 0) {
        eprintln!("error invalid project name");
        return 1;
    }

    let root_dir = if name == "." {
        cwd.to_path_buf()
    } else {
        cwd.join(&name)
    };
    let project = root_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&name)
        .to_string();

    let template = match resolve_template(&args, &options, reader) {
        Ok(tpl) => tpl,
        Err(StepError::Cancelled) => return 0,
        Err(StepError::Failed(msg)) => {
            eprintln!("error {msg}");
            return 1;
        }
    };

    let target_state = match inspect_target(&root_dir, &project) {
        Ok(state) => state,
        Err(msg) => {
            eprintln!("error {msg}");
            return 1;
        }
    };

    if args.dry_run {
        if matches!(target_state, TargetState::NonEmptyDir)
            && args.forced
            && let Err(msg) = ensure_safe_overwrite_target(&root_dir, cwd, &project)
        {
            eprintln!("error {msg}");
            return 1;
        }
        return match run_dry_run(&target_state, &project, &name, template, &args) {
            Ok(()) => 0,
            Err(StepError::Cancelled) => 0,
            Err(StepError::Failed(msg)) => {
                eprintln!("error {msg}");
                1
            }
        };
    }

    if let Err(msg) = validate_git_if_requested(&args) {
        eprintln!("error {msg}");
        return 1;
    }

    let action = match confirm_overwrite_if_needed(&target_state, &project, &args, reader) {
        Ok(action) => action,
        Err(StepError::Cancelled) => return 0,
        Err(StepError::Failed(msg)) => {
            eprintln!("error {msg}");
            return 1;
        }
    };

    if matches!(action, NonEmptyAction::Cancel) {
        return 0;
    }

    let ignore_existing = matches!(action, NonEmptyAction::IgnoreExisting);

    if matches!(target_state, TargetState::NonEmptyDir)
        && matches!(action, NonEmptyAction::Overwrite)
        && let Err(msg) = ensure_safe_overwrite_target(&root_dir, cwd, &project)
    {
        eprintln!("error {msg}");
        return 1;
    }

    if let Err(msg) =
        prepare_dir_for_scaffold(&root_dir, cwd, &project, &target_state, ignore_existing)
    {
        eprintln!("error {msg}");
        return 1;
    }

    if let Err(msg) = scaffold_builtin_template(&root_dir, &project, template, ignore_existing) {
        eprintln!("error {msg}");
        return 1;
    }

    if let Err(msg) = init_git(&root_dir, &args) {
        eprintln!("error {msg}");
        return 1;
    }

    print_next_steps(&root_dir, cwd, &project, template);
    0
}

fn plan_target_action(
    target_state: &TargetState,
    project: &str,
    args: &CreateArgs,
) -> Result<String, StepError> {
    match target_state {
        TargetState::NotFound => Ok(format!("create directory \"{project}\"")),
        TargetState::EmptyDir => Ok(format!("use existing directory \"{project}\"")),
        TargetState::NonEmptyDir => {
            if args.forced {
                Ok(format!(
                    "overwrite non-empty directory \"{project}\" (preserving .git)"
                ))
            } else if args.ignore_existing {
                Ok(format!(
                    "scaffold into non-empty directory \"{project}\" (ignoring existing files)"
                ))
            } else if args.yes {
                Err(StepError::Failed(format!(
                    "target directory \"{project}\" is not empty. Pass --forced to overwrite or --ignore-existing to keep existing files."
                )))
            } else {
                Ok(format!(
                    "prompt to overwrite or ignore existing files in non-empty directory \"{project}\" (preserving .git)"
                ))
            }
        }
        TargetState::File => {
            if args.ignore_existing {
                Err(StepError::Failed(format!(
                    "target \"{project}\" is not a directory. Cannot use --ignore-existing on a file; pass --forced to overwrite."
                )))
            } else if args.forced {
                Ok(format!("replace file \"{project}\" with directory"))
            } else if args.yes {
                Err(StepError::Failed(format!(
                    "target \"{project}\" is not a directory. Pass --forced to overwrite."
                )))
            } else {
                Ok(format!(
                    "prompt to replace file \"{project}\" with directory"
                ))
            }
        }
    }
}

fn run_dry_run(
    target_state: &TargetState,
    project: &str,
    raw_name: &str,
    template: BuiltinTemplate,
    args: &CreateArgs,
) -> Result<(), StepError> {
    let target_action = plan_target_action(target_state, project, args)?;
    println!("  Dry run (no files will be modified)");
    println!("  Target action: {target_action}");
    println!("  Template: {} (built-in offline)", template.name());
    println!("  Planned files:");
    for file in template.files() {
        validate_template_rel_path(file.path).map_err(StepError::Failed)?;
        if raw_name == "." {
            println!("    - {}", file.path);
        } else {
            println!("    - {project}/{}", file.path);
        }
    }

    if args.git {
        if supports_git() {
            println!("  Planned git: git init");
        } else {
            println!("  Planned git: unavailable (`git` not found on PATH; omit `--git`)");
            println!();
            return Err(StepError::Failed(missing_git_error()));
        }
    }
    println!();
    Ok(())
}

fn prompt_non_empty_action<R: BufRead>(
    project: &str,
    reader: &mut R,
) -> Result<NonEmptyAction, StepError> {
    println!("  Target directory \"{project}\" is not empty.");
    println!("  1) Cancel operation");
    println!("  2) Remove existing files and continue");
    println!("  3) Ignore files and continue");
    let eof_guidance = "stdin closed before non-empty directory action was selected; pass --forced to overwrite or --ignore-existing to keep existing files";
    loop {
        print!("Select an action [1-3] (1): ");
        let _ = io::stdout().flush();
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => return Err(StepError::Failed(eof_guidance.to_string())),
            Ok(_) => {}
            Err(err) => {
                return Err(StepError::Failed(format!(
                    "failed to read stdin ({err}); {eof_guidance}"
                )));
            }
        }
        match line.trim().to_ascii_lowercase().as_str() {
            "" | "1" | "cancel" | "c" | "n" | "no" => return Ok(NonEmptyAction::Cancel),
            "2" | "remove" | "overwrite" | "y" | "yes" => return Ok(NonEmptyAction::Overwrite),
            "3" | "ignore" | "ignore-existing" | "i" => return Ok(NonEmptyAction::IgnoreExisting),
            _ => {
                eprintln!("Invalid selection. Enter 1 (cancel), 2 (remove), or 3 (ignore).");
            }
        }
    }
}

fn confirm_overwrite_if_needed<R: BufRead>(
    target_state: &TargetState,
    project: &str,
    args: &CreateArgs,
    reader: &mut R,
) -> Result<NonEmptyAction, StepError> {
    match target_state {
        TargetState::NotFound | TargetState::EmptyDir => Ok(NonEmptyAction::Overwrite),
        TargetState::NonEmptyDir => {
            if args.forced {
                return Ok(NonEmptyAction::Overwrite);
            }
            if args.ignore_existing {
                return Ok(NonEmptyAction::IgnoreExisting);
            }
            if args.yes {
                return Err(StepError::Failed(format!(
                    "target directory \"{project}\" is not empty. Pass --forced to overwrite or --ignore-existing to keep existing files."
                )));
            }
            prompt_non_empty_action(project, reader)
        }
        TargetState::File => {
            if args.ignore_existing {
                return Err(StepError::Failed(format!(
                    "target \"{project}\" is not a directory. Cannot use --ignore-existing on a file; pass --forced to overwrite."
                )));
            }
            if args.forced {
                return Ok(NonEmptyAction::Overwrite);
            }
            if args.yes {
                return Err(StepError::Failed(format!(
                    "target \"{project}\" is not a directory. Pass --forced to overwrite."
                )));
            }
            println!("  Target \"{project}\" is not a directory.");
            let confirmed = confirm(
                "Remove existing files and continue?",
                "stdin closed before overwrite confirmation; pass --forced to overwrite non-interactively",
                reader,
            )?;
            if !confirmed {
                return Err(StepError::Cancelled);
            }
            Ok(NonEmptyAction::Overwrite)
        }
    }
}
