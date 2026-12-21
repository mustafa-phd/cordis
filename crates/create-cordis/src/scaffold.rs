use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::args::{
    CreateArgs, ScaffoldOptions, format_help, format_unknown_template_error, try_parse_args,
};
use crate::templates::{
    BUILTIN_TEMPLATES, BuiltinTemplate, SUPPORTED_TEMPLATE_NAMES, render_template_contents,
    to_valid_cargo_name, validate_template_rel_path,
};

enum StepError {
    Cancelled,
    Failed(String),
}

enum TargetState {
    NotFound,
    EmptyDir,
    NonEmptyDir,
    File,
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

pub(crate) fn run_scaffold_with_reader<R: BufRead>(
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

    if matches!(target_state, TargetState::NonEmptyDir)
        && let Err(msg) = ensure_safe_overwrite_target(&root_dir, cwd, &project)
    {
        eprintln!("error {msg}");
        return 1;
    }

    if args.dry_run {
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

    if let Err(err) = confirm_overwrite_if_needed(&target_state, &project, &args, reader) {
        return match err {
            StepError::Cancelled => 0,
            StepError::Failed(msg) => {
                eprintln!("error {msg}");
                1
            }
        };
    }

    if let Err(msg) = prepare_dir(&root_dir, cwd, &project, &target_state) {
        eprintln!("error {msg}");
        return 1;
    }

    if let Err(msg) = scaffold_builtin_template(&root_dir, &project, template) {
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

fn default_project_name(options: &ScaffoldOptions) -> String {
    if options.name.is_empty() {
        "cordis-app".to_string()
    } else {
        format!("{}-app", options.name)
    }
}

fn is_git_entry(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .is_some_and(|s| s.eq_ignore_ascii_case(".git"))
}

fn read_prompt_line<R: BufRead>(reader: &mut R, eof_guidance: &str) -> Result<String, StepError> {
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) => Err(StepError::Failed(eof_guidance.to_string())),
        Ok(_) => Ok(line),
        Err(err) => Err(StepError::Failed(format!(
            "failed to read stdin ({err}); {eof_guidance}"
        ))),
    }
}

fn get_project_name<R: BufRead>(
    args: &CreateArgs,
    options: &ScaffoldOptions,
    reader: &mut R,
) -> Result<String, StepError> {
    if let Some(ref p) = args.project {
        return Ok(p.clone());
    }
    let default_name = default_project_name(options);
    if args.yes {
        return Ok(default_name);
    }
    print!("Project name ({default_name}): ");
    let _ = io::stdout().flush();
    let line = read_prompt_line(
        reader,
        "stdin closed before project name was provided; pass a project name or --yes for non-interactive mode",
    )?;
    let trimmed = line.trim();
    if trimmed.is_empty() {
        Ok(default_name)
    } else {
        Ok(trimmed.to_string())
    }
}

fn confirm<R: BufRead>(
    message: &str,
    eof_guidance: &str,
    reader: &mut R,
) -> Result<bool, StepError> {
    print!("{message} (Y/n) ");
    let _ = io::stdout().flush();
    let line = read_prompt_line(reader, eof_guidance)?;
    let trimmed = line.trim().to_ascii_lowercase();
    Ok(trimmed.is_empty() || trimmed == "y" || trimmed == "yes")
}

fn select_template_interactive<R: BufRead>(reader: &mut R) -> Result<BuiltinTemplate, StepError> {
    let count = BUILTIN_TEMPLATES.len();
    println!("Select a template:");
    for (idx, &tpl) in BUILTIN_TEMPLATES.iter().enumerate() {
        println!("  {}) {:<18} - {}", idx + 1, tpl.name(), tpl.description());
    }
    let eof_msg = format!(
        "stdin closed before template was selected; pass --template <{SUPPORTED_TEMPLATE_NAMES}> or --yes for non-interactive mode"
    );
    loop {
        print!("Template [1-{count} or name] (rust-app): ");
        let _ = io::stdout().flush();
        let line = read_prompt_line(reader, &eof_msg)?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Ok(BuiltinTemplate::RustApp);
        }
        if let Ok(index) = trimmed.parse::<usize>()
            && (1..=count).contains(&index)
        {
            return Ok(BUILTIN_TEMPLATES[index - 1]);
        }
        if let Some(tpl) = BuiltinTemplate::from_name(trimmed) {
            return Ok(tpl);
        }
        eprintln!("Invalid template selection. Enter 1-{count} or {SUPPORTED_TEMPLATE_NAMES}.");
    }
}

fn resolve_template<R: BufRead>(
    args: &CreateArgs,
    options: &ScaffoldOptions,
    reader: &mut R,
) -> Result<BuiltinTemplate, StepError> {
    if let Some(tpl) = args
        .template
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return BuiltinTemplate::from_name(tpl)
            .ok_or_else(|| StepError::Failed(format_unknown_template_error(tpl)));
    }

    if args.yes {
        return Ok(
            BuiltinTemplate::from_name(&options.template).unwrap_or(BuiltinTemplate::RustApp)
        );
    }

    select_template_interactive(reader)
}

fn inspect_target(root_dir: &Path, project: &str) -> Result<TargetState, String> {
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
            } else if args.yes {
                Err(StepError::Failed(format!(
                    "target directory \"{project}\" is not empty. Pass --forced to overwrite."
                )))
            } else {
                Ok(format!(
                    "prompt to overwrite non-empty directory \"{project}\" (preserving .git)"
                ))
            }
        }
        TargetState::File => {
            if args.forced {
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

fn confirm_overwrite_if_needed<R: BufRead>(
    target_state: &TargetState,
    project: &str,
    args: &CreateArgs,
    reader: &mut R,
) -> Result<(), StepError> {
    let (prompt_msg, yes_err_msg) = match target_state {
        TargetState::NotFound | TargetState::EmptyDir => return Ok(()),
        TargetState::NonEmptyDir => (
            format!("  Target directory \"{project}\" is not empty."),
            format!("target directory \"{project}\" is not empty. Pass --forced to overwrite."),
        ),
        TargetState::File => (
            format!("  Target \"{project}\" is not a directory."),
            format!("target \"{project}\" is not a directory. Pass --forced to overwrite."),
        ),
    };

    if args.forced {
        return Ok(());
    }
    if args.yes {
        return Err(StepError::Failed(yes_err_msg));
    }

    println!("{prompt_msg}");
    let confirmed = confirm(
        "Remove existing files and continue?",
        "stdin closed before overwrite confirmation; pass --forced or --yes for non-interactive mode",
        reader,
    )?;
    if !confirmed {
        return Err(StepError::Cancelled);
    }
    Ok(())
}

fn ensure_safe_overwrite_target(root_dir: &Path, cwd: &Path, project: &str) -> Result<(), String> {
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

fn prepare_dir(
    root_dir: &Path,
    cwd: &Path,
    project: &str,
    target_state: &TargetState,
) -> Result<(), String> {
    match target_state {
        TargetState::NotFound => {
            std::fs::create_dir_all(root_dir)
                .map_err(|e| format!("failed to create directory \"{project}\": {e}"))?;
        }
        TargetState::EmptyDir => {}
        TargetState::NonEmptyDir => {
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

pub(crate) fn write_template_files(
    root_dir: &Path,
    project: &str,
    tpl: BuiltinTemplate,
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
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(format!(
                        "refusing to overwrite symlink at \"{}\"",
                        target.display()
                    ));
                }
                Ok(_) | Err(_) => {}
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

fn scaffold_builtin_template(
    root_dir: &Path,
    project: &str,
    tpl: BuiltinTemplate,
) -> Result<(), String> {
    println!("  Scaffolding {} project in {project} ...", tpl.name());
    write_template_files(root_dir, project, tpl)?;
    println!("  Done.\n");
    Ok(())
}

fn supports_git() -> bool {
    Command::new("git")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn missing_git_error() -> String {
    "requested `--git`, but the `git` binary was not found on PATH; install `git` or omit `--git`"
        .to_string()
}

fn validate_git_if_requested(args: &CreateArgs) -> Result<(), String> {
    if args.git && !supports_git() {
        return Err(missing_git_error());
    }
    Ok(())
}

fn init_git(root_dir: &Path, args: &CreateArgs) -> Result<(), String> {
    if !args.git {
        return Ok(());
    }
    if !supports_git() {
        return Err(missing_git_error());
    }
    println!("  Initializing git repository ...");
    let output = Command::new("git")
        .arg("init")
        .current_dir(root_dir)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed to run git init: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return if stderr.is_empty() {
            Err(format!("git init failed with status {}", output.status))
        } else {
            Err(format!("git init failed: {stderr}"))
        };
    }
    println!("  Done.\n");
    Ok(())
}

fn print_cd_step(root_dir: &Path, cwd: &Path) {
    if root_dir != cwd {
        let related = root_dir.strip_prefix(cwd).unwrap_or(root_dir);
        if !related.as_os_str().is_empty() {
            println!("  cd {}", related.display());
        }
    }
}

fn print_next_steps(root_dir: &Path, cwd: &Path, project: &str, template: BuiltinTemplate) {
    match template {
        BuiltinTemplate::RustApp => {
            println!("  You can build and run it with:\n");
            print_cd_step(root_dir, cwd);
            println!("  cargo check");
            println!("  cargo test");
            println!("  cargo run");
            println!("  cordis check");
            println!("  cordis doctor");
            println!("  cordis run");
            println!();
        }
        BuiltinTemplate::WasmPlugin => {
            let crate_ident = to_valid_cargo_name(project).replace('-', "_");
            println!("  You can test, develop, and ship signed builds with:\n");
            print_cd_step(root_dir, cwd);
            println!("  cargo test");
            println!(
                "  cordis dev                       # auto-signs with an ephemeral ML-DSA-65 dev key"
            );
            println!("  cordis check");
            println!("  cordis doctor");
            println!("  # signed production build & strict run:");
            println!("  cordis keygen");
            println!("  cordis build --release --sign-key ./cordis.key");
            println!("  cordis run --trust-key ./cordis.pub");
            println!("  # or preload the compiled component directly:");
            println!(
                "  cordis run --wasm ./target/wasm32-wasip2/release/{crate_ident}.wasm --trust-key ./cordis.pub"
            );
            println!();
        }
        BuiltinTemplate::WasmPluginC => {
            let crate_ident = to_valid_cargo_name(project).replace('-', "_");
            println!("  You can build, sign, and run your C WASM plugin with:\n");
            print_cd_step(root_dir, cwd);
            println!("  make");
            println!("  cordis keygen");
            println!("  cordis sign-wasm ./build/{crate_ident}.wasm --key ./cordis.ml-dsa-65.sk");
            println!(
                "  cordis verify-wasm ./build/{crate_ident}.wasm --trust-key ./cordis.ml-dsa-65.pk"
            );
            println!("  cordis run --trust-key ./cordis.ml-dsa-65.pk");
            println!();
        }
        BuiltinTemplate::WasmPluginGo => {
            let crate_ident = to_valid_cargo_name(project).replace('-', "_");
            println!("  You can build, sign, and run your Go WASM plugin with:\n");
            print_cd_step(root_dir, cwd);
            println!("  wit-bindgen-go generate --world plugin --out internal/gen ./wit");
            println!("  mkdir -p build");
            println!(
                "  tinygo build -target=wasip2 --wit-package ./wit --wit-world plugin -o ./build/{crate_ident}.wasm ."
            );
            println!("  cordis keygen");
            println!("  cordis sign-wasm ./build/{crate_ident}.wasm --key ./cordis.ml-dsa-65.sk");
            println!(
                "  cordis verify-wasm ./build/{crate_ident}.wasm --trust-key ./cordis.ml-dsa-65.pk"
            );
            println!("  cordis run --trust-key ./cordis.ml-dsa-65.pk");
            println!();
        }
        BuiltinTemplate::WasmPluginPython => {
            let crate_ident = to_valid_cargo_name(project).replace('-', "_");
            println!("  You can build, sign, and run your Python WASM plugin with:\n");
            print_cd_step(root_dir, cwd);
            println!("  mkdir -p build");
            println!(
                "  componentize-py -d wit -w plugin componentize app -o ./build/{crate_ident}.wasm"
            );
            println!("  cordis keygen");
            println!("  cordis sign-wasm ./build/{crate_ident}.wasm --key ./cordis.ml-dsa-65.sk");
            println!(
                "  cordis verify-wasm ./build/{crate_ident}.wasm --trust-key ./cordis.ml-dsa-65.pk"
            );
            println!("  cordis run --trust-key ./cordis.ml-dsa-65.pk");
            println!();
        }
        BuiltinTemplate::WasmPluginJs => {
            let crate_ident = to_valid_cargo_name(project).replace('-', "_");
            println!("  You can build, sign, and run your JS/TS WASM plugin with:\n");
            print_cd_step(root_dir, cwd);
            println!("  npm install && npm run build");
            println!("  cordis keygen");
            println!("  cordis sign-wasm ./build/{crate_ident}.wasm --key ./cordis.ml-dsa-65.sk");
            println!(
                "  cordis verify-wasm ./build/{crate_ident}.wasm --trust-key ./cordis.ml-dsa-65.pk"
            );
            println!("  cordis run --trust-key ./cordis.ml-dsa-65.pk");
            println!();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn temp_test_dir(tag: &str) -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "cordis-scaffold-unit-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn stdin_eof_exits_nonzero_and_leaves_no_partial_dir() {
        let cwd = temp_test_dir("eof-project-name");
        let mut empty = Cursor::new(Vec::<u8>::new());
        let code = run_scaffold_with_reader(ScaffoldOptions::default(), &[], &cwd, &mut empty);
        assert_eq!(code, 1);
        assert!(std::fs::read_dir(&cwd).unwrap().next().is_none());

        let cwd2 = temp_test_dir("eof-template-picker");
        let mut empty2 = Cursor::new(Vec::<u8>::new());
        let code2 = run_scaffold_with_reader(
            ScaffoldOptions::default(),
            &["demo".to_string()],
            &cwd2,
            &mut empty2,
        );
        assert_eq!(code2, 1);
        assert!(!cwd2.join("demo").exists());

        let _ = std::fs::remove_dir_all(&cwd);
        let _ = std::fs::remove_dir_all(&cwd2);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_preexisting_symlinked_parent_directory() {
        use std::os::unix::fs::symlink;

        let base = temp_test_dir("symlink-parent");
        let outside = base.join("outside");
        let target = base.join("app");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(&target).unwrap();
        symlink(&outside, target.join("src")).unwrap();

        let err = write_template_files(&target, "app", BuiltinTemplate::RustApp).unwrap_err();
        assert!(
            err.contains("symlinked directory"),
            "expected symlink rejection, got: {err}"
        );
        assert!(!outside.join("main.rs").exists());
        assert!(!target.join("Cargo.toml").exists());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn ensure_safe_overwrite_target_blocks_cwd_and_ancestors_and_allows_siblings() {
        let base = temp_test_dir("overwrite-ancestry");
        let app = base.join("app");
        let app2 = base.join("app2");
        let nested = app.join("nested");
        let child = nested.join("child");
        std::fs::create_dir_all(&child).unwrap();
        std::fs::create_dir_all(&app2).unwrap();

        // Current working directory and ancestors must be rejected.
        assert!(ensure_safe_overwrite_target(&nested, &nested, ".").is_err());
        assert!(ensure_safe_overwrite_target(&nested.join(".."), &nested, "..").is_err());
        assert!(ensure_safe_overwrite_target(&app, &nested, "app").is_err());
        assert!(ensure_safe_overwrite_target(&base, &nested, "base").is_err());

        #[cfg(unix)]
        {
            let err = ensure_safe_overwrite_target(Path::new("/"), &nested, "/").unwrap_err();
            assert!(err.contains("ancestor directory"), "got: {err}");
        }

        // Fail closed when canonicalization returns an I/O error.
        let missing = base.join("does-not-exist");
        assert!(ensure_safe_overwrite_target(&missing, &nested, "does-not-exist").is_err());
        assert!(ensure_safe_overwrite_target(&child, &missing, "child").is_err());

        // Child and sibling directories (including shared-prefix sibling `/tmp/.../app` vs `app2`) are allowed.
        assert!(ensure_safe_overwrite_target(&child, &nested, "child").is_ok());
        assert!(ensure_safe_overwrite_target(&app, &app2, "app").is_ok());
        assert!(ensure_safe_overwrite_target(&app2, &app, "app2").is_ok());

        // Defense in depth: prepare_dir refuses to wipe cwd even if called directly.
        std::fs::write(nested.join("keep.txt"), "safe").unwrap();
        let err = prepare_dir(&nested, &nested, ".", &TargetState::NonEmptyDir).unwrap_err();
        assert!(err.contains("ancestor directory"), "got: {err}");
        assert_eq!(
            std::fs::read_to_string(nested.join("keep.txt")).unwrap(),
            "safe"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn ensure_safe_overwrite_target_resolves_symlinked_cwd_and_parent() {
        use std::os::unix::fs::symlink;

        let base = temp_test_dir("overwrite-symlink-ancestry");
        let real_parent = base.join("real");
        let real_sub = real_parent.join("sub");
        let linked_parent = base.join("linked");
        std::fs::create_dir_all(&real_sub).unwrap();
        symlink(&real_parent, &linked_parent).unwrap();

        let symlinked_cwd = linked_parent.join("sub");
        assert!(ensure_safe_overwrite_target(&real_sub, &symlinked_cwd, "sub").is_err());
        assert!(ensure_safe_overwrite_target(&real_parent, &symlinked_cwd, "real").is_err());

        let _ = std::fs::remove_dir_all(&base);
    }
}
