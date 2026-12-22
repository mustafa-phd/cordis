use std::fs;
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

const MISSING_GIT_ERR: &str =
    "requested `--git`, but the `git` binary was not found on PATH; install `git` or omit `--git`";

#[doc(hidden)]
pub enum TargetState {
    NotFound,
    EmptyDir,
    NonEmptyDir,
    File,
}

/// Runs the `create-cordis` CLI against `raw_args` in `cwd`, returning the process exit code.
pub fn run_scaffold(options: ScaffoldOptions, raw_args: &[String], cwd: &Path) -> i32 {
    run_scaffold_with_reader(options, raw_args, cwd, &mut io::stdin().lock())
}

/// Runs the scaffolder with pre-parsed [`CreateArgs`] in `cwd`, returning the process exit code.
pub fn run_scaffold_with_args(options: ScaffoldOptions, args: CreateArgs, cwd: &Path) -> i32 {
    run_scaffold_with_args_and_reader(options, args, cwd, &mut io::stdin().lock())
}

#[doc(hidden)]
pub fn run_scaffold_with_reader<R: BufRead>(
    options: ScaffoldOptions,
    raw_args: &[String],
    cwd: &Path,
    reader: &mut R,
) -> i32 {
    match try_parse_args(raw_args) {
        Ok(args) => run_scaffold_with_args_and_reader(options, args, cwd, reader),
        Err(err) => {
            eprintln!("error {err}\nFor more information, try '--help'.");
            1
        }
    }
}

fn run_scaffold_with_args_and_reader<R: BufRead>(
    options: ScaffoldOptions,
    args: CreateArgs,
    cwd: &Path,
    reader: &mut R,
) -> i32 {
    match run_scaffold_inner(options, args, cwd, reader) {
        Ok(()) => 0,
        Err(msg) => {
            eprintln!("error {msg}");
            1
        }
    }
}

fn run_scaffold_inner<R: BufRead>(
    options: ScaffoldOptions,
    args: CreateArgs,
    cwd: &Path,
    reader: &mut R,
) -> Result<(), String> {
    if args.help {
        println!("{}", format_help(Some(&options.name)));
        return Ok(());
    }
    if args.version {
        println!("{}", options.version);
        return Ok(());
    }
    if args.forced && args.ignore_existing {
        return Err("cannot use --forced and --ignore-existing together".into());
    }

    println!("\n  create {}  v{}\n", options.name, options.version);

    let name = get_project_name(&args, &options, reader)?;
    if name.is_empty() || name.bytes().any(|b| b == 0) {
        return Err("invalid project name".into());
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

    let template = resolve_template(&args, &options, reader)?;
    let state = inspect_target(&root_dir, &project)?;

    if args.dry_run {
        if matches!(state, TargetState::NonEmptyDir) && args.forced {
            ensure_safe_overwrite_target(&root_dir, cwd, &project)?;
        }
        return run_dry_run(&state, &project, &name, template, &args);
    }

    if args.git && !supports_git() {
        return Err(MISSING_GIT_ERR.into());
    }

    let Some(ignore_existing) = confirm_target_action(&state, &project, &args, reader)? else {
        return Ok(());
    };
    if matches!(state, TargetState::NonEmptyDir) && !ignore_existing {
        ensure_safe_overwrite_target(&root_dir, cwd, &project)?;
    }

    prepare_dir_for_scaffold(&root_dir, cwd, &project, &state, ignore_existing)?;
    println!("  Scaffolding {} project in {project} ...", template.name());
    write_template_files_for_scaffold(&root_dir, &project, template, ignore_existing)?;
    println!("  Done.\n");

    if args.git {
        init_git(&root_dir)?;
    }
    print_next_steps(&root_dir, cwd, &project, template);
    Ok(())
}

fn is_git_entry(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .is_some_and(|s| s.eq_ignore_ascii_case(".git"))
}

fn inspect_target(root_dir: &Path, project: &str) -> Result<TargetState, String> {
    match fs::symlink_metadata(root_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(TargetState::NotFound),
        Err(e) => Err(format!("failed to access target \"{project}\": {e}")),
        Ok(m) if m.file_type().is_symlink() => Err(format!(
            "refusing to scaffold into symlink target \"{project}\""
        )),
        Ok(m) if m.is_dir() => {
            for entry in fs::read_dir(root_dir)
                .map_err(|e| format!("failed to read target directory \"{project}\": {e}"))?
            {
                let entry = entry
                    .map_err(|e| format!("failed to read target directory \"{project}\": {e}"))?;
                if !is_git_entry(&entry.file_name()) {
                    return Ok(TargetState::NonEmptyDir);
                }
            }
            Ok(TargetState::EmptyDir)
        }
        Ok(_) => Ok(TargetState::File),
    }
}

#[doc(hidden)]
pub fn ensure_safe_overwrite_target(
    root_dir: &Path,
    cwd: &Path,
    project: &str,
) -> Result<(), String> {
    let canonical_root = fs::canonicalize(root_dir).map_err(|e| {
        format!("refusing to overwrite target \"{project}\": failed to resolve target path: {e}")
    })?;
    let canonical_cwd = fs::canonicalize(cwd).map_err(|e| {
        format!("refusing to overwrite target \"{project}\": failed to resolve current working directory: {e}")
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
    state: &TargetState,
) -> Result<(), String> {
    prepare_dir_for_scaffold(root_dir, cwd, project, state, false)
}

fn prepare_dir_for_scaffold(
    root_dir: &Path,
    cwd: &Path,
    project: &str,
    state: &TargetState,
    ignore_existing: bool,
) -> Result<(), String> {
    match state {
        TargetState::NotFound => fs::create_dir_all(root_dir)
            .map_err(|e| format!("failed to create directory \"{project}\": {e}")),
        TargetState::EmptyDir => Ok(()),
        TargetState::NonEmptyDir if ignore_existing => Ok(()),
        TargetState::NonEmptyDir => {
            ensure_safe_overwrite_target(root_dir, cwd, project)?;
            for entry in fs::read_dir(root_dir)
                .map_err(|e| format!("failed to read target directory \"{project}\": {e}"))?
            {
                let entry = entry
                    .map_err(|e| format!("failed to read target directory \"{project}\": {e}"))?;
                if is_git_entry(&entry.file_name()) {
                    continue;
                }
                let path = entry.path();
                let ft = entry
                    .file_type()
                    .map_err(|e| format!("failed to inspect \"{}\": {e}", path.display()))?;
                let res = if ft.is_dir() && !ft.is_symlink() {
                    fs::remove_dir_all(&path)
                } else {
                    fs::remove_file(&path)
                };
                res.map_err(|e| format!("failed to remove \"{}\": {e}", path.display()))?;
            }
            Ok(())
        }
        TargetState::File if ignore_existing => Err(format!(
            "target \"{project}\" is not a directory. Cannot use --ignore-existing on a file; pass --forced to overwrite."
        )),
        TargetState::File => {
            fs::remove_file(root_dir)
                .map_err(|e| format!("failed to remove \"{project}\": {e}"))?;
            fs::create_dir_all(root_dir)
                .map_err(|e| format!("failed to create directory \"{project}\": {e}"))
        }
    }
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
        match fs::symlink_metadata(&cur) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur).map_err(|e| e.to_string())?;
                created_dirs.push(cur.clone());
            }
            Err(e) => return Err(e.to_string()),
            Ok(m) if m.file_type().is_symlink() => {
                return Err(format!(
                    "refusing to write through symlinked directory \"{}\"",
                    cur.display()
                ));
            }
            Ok(m) if !m.is_dir() => {
                return Err(format!(
                    "expected directory at \"{}\" but found non-directory",
                    cur.display()
                ));
            }
            Ok(_) => {}
        }
    }
    Ok(())
}

#[doc(hidden)]
pub fn write_template_files(
    root_dir: &Path,
    project: &str,
    tpl: BuiltinTemplate,
) -> Result<(), String> {
    write_template_files_for_scaffold(root_dir, project, tpl, false)
}

fn write_template_files_for_scaffold(
    root_dir: &Path,
    project: &str,
    tpl: BuiltinTemplate,
    ignore_existing: bool,
) -> Result<(), String> {
    let cargo_name = to_valid_cargo_name(project);
    let crate_ident = cargo_name.replace('-', "_");
    let (mut created_files, mut created_dirs) = (Vec::new(), Vec::new());

    let result = (|| -> Result<(), String> {
        for file in tpl.files() {
            let target = root_dir.join(validate_template_rel_path(file.path)?);
            if let Some(parent) = target.parent() {
                create_dir_all_checked(root_dir, parent, &mut created_dirs)?;
            }
            match fs::symlink_metadata(&target) {
                Ok(m) if m.file_type().is_symlink() => {
                    return Err(format!(
                        "refusing to overwrite symlink at \"{}\"",
                        target.display()
                    ));
                }
                Ok(m) if ignore_existing && m.is_file() => continue,
                Ok(_) if ignore_existing => {
                    return Err(format!(
                        "expected file at \"{}\" but found non-file",
                        target.display()
                    ));
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("failed to inspect \"{}\": {e}", target.display())),
            }
            let rendered = render_template_contents(file.contents, &cargo_name, &crate_ident);
            fs::write(&target, rendered).map_err(|e| e.to_string())?;
            created_files.push(target);
        }
        Ok(())
    })();

    if result.is_err() {
        for f in created_files.iter().rev() {
            let _ = fs::remove_file(f);
        }
        for d in created_dirs.iter().rev() {
            let _ = fs::remove_dir(d);
        }
    }
    result
}

fn read_prompt_line<R: BufRead>(prompt: &str, eof: &str, reader: &mut R) -> Result<String, String> {
    print!("{prompt}");
    let _ = io::stdout().flush();
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) => Err(eof.to_string()),
        Ok(_) => Ok(line),
        Err(e) => Err(format!("failed to read stdin ({e}); {eof}")),
    }
}

fn get_project_name<R: BufRead>(
    args: &CreateArgs,
    opts: &ScaffoldOptions,
    reader: &mut R,
) -> Result<String, String> {
    if let Some(ref p) = args.project {
        return Ok(p.clone());
    }
    let default = if opts.name.is_empty() {
        "cordis-app".into()
    } else {
        format!("{}-app", opts.name)
    };
    if args.yes {
        return Ok(default);
    }
    let line = read_prompt_line(
        &format!("Project name ({default}): "),
        "stdin closed before project name was provided; pass a project name or --yes for non-interactive mode",
        reader,
    )?;
    let t = line.trim();
    Ok(if t.is_empty() { default } else { t.to_string() })
}

fn resolve_template<R: BufRead>(
    args: &CreateArgs,
    opts: &ScaffoldOptions,
    reader: &mut R,
) -> Result<BuiltinTemplate, String> {
    if let Some(tpl) = args
        .template
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return BuiltinTemplate::from_name(tpl).ok_or_else(|| format_unknown_template_error(tpl));
    }
    if args.yes {
        return Ok(BuiltinTemplate::from_name(&opts.template).unwrap_or(BuiltinTemplate::RustApp));
    }
    let count = BUILTIN_TEMPLATES.len();
    println!("Select a template:");
    for (idx, &tpl) in BUILTIN_TEMPLATES.iter().enumerate() {
        println!("  {}) {:<18} - {}", idx + 1, tpl.name(), tpl.description());
    }
    let eof = format!(
        "stdin closed before template was selected; pass --template <{SUPPORTED_TEMPLATE_NAMES}> or --yes for non-interactive mode"
    );
    let prompt = format!("Template [1-{count} or name] (rust-app): ");
    loop {
        let t = read_prompt_line(&prompt, &eof, reader)?;
        let t = t.trim();
        if t.is_empty() {
            return Ok(BuiltinTemplate::RustApp);
        }
        if let Ok(i) = t.parse::<usize>()
            && (1..=count).contains(&i)
        {
            return Ok(BUILTIN_TEMPLATES[i - 1]);
        }
        if let Some(tpl) = BuiltinTemplate::from_name(t) {
            return Ok(tpl);
        }
        eprintln!("Invalid template selection. Enter 1-{count} or {SUPPORTED_TEMPLATE_NAMES}.");
    }
}

fn check_non_interactive_target(
    state: &TargetState,
    project: &str,
    args: &CreateArgs,
) -> Result<(), String> {
    match state {
        TargetState::NonEmptyDir if !args.forced && !args.ignore_existing && args.yes => {
            Err(format!(
                "target directory \"{project}\" is not empty. Pass --forced to overwrite or --ignore-existing to keep existing files."
            ))
        }
        TargetState::File if args.ignore_existing => Err(format!(
            "target \"{project}\" is not a directory. Cannot use --ignore-existing on a file; pass --forced to overwrite."
        )),
        TargetState::File if !args.forced && args.yes => Err(format!(
            "target \"{project}\" is not a directory. Pass --forced to overwrite."
        )),
        _ => Ok(()),
    }
}

/// Returns `Ok(None)` if cancelled, `Ok(Some(ignore_existing))` to proceed.
fn confirm_target_action<R: BufRead>(
    state: &TargetState,
    project: &str,
    args: &CreateArgs,
    reader: &mut R,
) -> Result<Option<bool>, String> {
    check_non_interactive_target(state, project, args)?;
    match state {
        TargetState::NotFound | TargetState::EmptyDir => Ok(Some(false)),
        TargetState::NonEmptyDir if args.forced => Ok(Some(false)),
        TargetState::NonEmptyDir if args.ignore_existing => Ok(Some(true)),
        TargetState::NonEmptyDir => {
            println!(
                "  Target directory \"{project}\" is not empty.\n  1) Cancel operation\n  2) Remove existing files and continue\n  3) Ignore files and continue"
            );
            let eof = "stdin closed before non-empty directory action was selected; pass --forced to overwrite or --ignore-existing to keep existing files";
            loop {
                match read_prompt_line("Select an action [1-3] (1): ", eof, reader)?
                    .trim()
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "" | "1" | "cancel" | "c" | "n" | "no" => return Ok(None),
                    "2" | "remove" | "overwrite" | "y" | "yes" => return Ok(Some(false)),
                    "3" | "ignore" | "ignore-existing" | "i" => return Ok(Some(true)),
                    _ => {
                        eprintln!("Invalid selection. Enter 1 (cancel), 2 (remove), or 3 (ignore).")
                    }
                }
            }
        }
        TargetState::File if args.forced => Ok(Some(false)),
        TargetState::File => {
            println!("  Target \"{project}\" is not a directory.");
            let ans = read_prompt_line(
                "Remove existing files and continue? (Y/n) ",
                "stdin closed before overwrite confirmation; pass --forced to overwrite non-interactively",
                reader,
            )?;
            let t = ans.trim().to_ascii_lowercase();
            Ok((t.is_empty() || t == "y" || t == "yes").then_some(false))
        }
    }
}

fn run_dry_run(
    state: &TargetState,
    project: &str,
    raw_name: &str,
    template: BuiltinTemplate,
    args: &CreateArgs,
) -> Result<(), String> {
    check_non_interactive_target(state, project, args)?;
    let action = match state {
        TargetState::NotFound => format!("create directory \"{project}\""),
        TargetState::EmptyDir => format!("use existing directory \"{project}\""),
        TargetState::NonEmptyDir if args.forced => {
            format!("overwrite non-empty directory \"{project}\" (preserving .git)")
        }
        TargetState::NonEmptyDir if args.ignore_existing => {
            format!("scaffold into non-empty directory \"{project}\" (ignoring existing files)")
        }
        TargetState::NonEmptyDir => format!(
            "prompt to overwrite or ignore existing files in non-empty directory \"{project}\" (preserving .git)"
        ),
        TargetState::File if args.forced => format!("replace file \"{project}\" with directory"),
        TargetState::File => format!("prompt to replace file \"{project}\" with directory"),
    };
    println!(
        "  Dry run (no files will be modified)\n  Target action: {action}\n  Template: {} (built-in offline)\n  Planned files:",
        template.name()
    );
    for file in template.files() {
        validate_template_rel_path(file.path)?;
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
            println!("  Planned git: unavailable (`git` not found on PATH; omit `--git`)\n");
            return Err(MISSING_GIT_ERR.into());
        }
    }
    println!();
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

fn init_git(root_dir: &Path) -> Result<(), String> {
    if !supports_git() {
        return Err(MISSING_GIT_ERR.into());
    }
    println!("  Initializing git repository ...");
    let out = Command::new("git")
        .arg("init")
        .current_dir(root_dir)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed to run git init: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            format!("git init failed with status {}", out.status)
        } else {
            format!("git init failed: {stderr}")
        });
    }
    println!("  Done.\n");
    Ok(())
}

fn print_next_steps(root_dir: &Path, cwd: &Path, project: &str, template: BuiltinTemplate) {
    let cd_line = (root_dir != cwd)
        .then(|| root_dir.strip_prefix(cwd).unwrap_or(root_dir))
        .filter(|rel| !rel.as_os_str().is_empty())
        .map(|rel| format!("  cd {}\n", rel.display()))
        .unwrap_or_default();
    let cargo_name = to_valid_cargo_name(project);
    let crate_ident = cargo_name.replace('-', "_");
    let name_flag = if cargo_name != crate_ident {
        format!(" --plugin-name {cargo_name}")
    } else {
        String::new()
    };

    match template {
        BuiltinTemplate::RustApp => print!(
            "  You can build and run it with:

{cd_line}  cargo check
  cargo test
  cargo run
  cordis check
  cordis doctor
  cordis run

"
        ),
        BuiltinTemplate::WasmPlugin => print!(
            "  You can test, develop, and ship signed builds with:

{cd_line}  cargo test
  cordis dev                       # auto-signs with an ephemeral ML-DSA-65 dev key
  cordis check
  cordis doctor
  # signed production build & strict run:
  cordis keygen
  cordis build --release --sign-key ./cordis.ml-dsa-65.sk
  cordis run --trust-key ./cordis.ml-dsa-65.pk
  # or preload the compiled component directly:
  cordis run --wasm ./target/wasm32-wasip2/release/{crate_ident}.wasm --trust-key ./cordis.ml-dsa-65.pk

"
        ),
        _ => {
            let (lang, pre, tool, manual) = match template {
                BuiltinTemplate::WasmPluginC => ("C", "", "Make", "  make\n".into()),
                BuiltinTemplate::WasmPluginCpp => ("C++", "", "Make", "  make\n".into()),
                BuiltinTemplate::WasmPluginGo => (
                    "Go",
                    "  wit-bindgen-go generate --world plugin --out internal/gen ./wit\n",
                    "TinyGo",
                    format!("  mkdir -p build\n  tinygo build -target=wasip2 --wit-package ./wit --wit-world plugin -o ./build/{crate_ident}.wasm .\n"),
                ),
                BuiltinTemplate::WasmPluginPython => (
                    "Python",
                    "",
                    "componentize-py",
                    format!("  mkdir -p build\n  componentize-py -d wit -w plugin componentize app -o ./build/{crate_ident}.wasm\n"),
                ),
                BuiltinTemplate::WasmPluginJs => ("JavaScript", "  npm install\n", "jco", "  npm run build\n".into()),
                BuiltinTemplate::WasmPluginTs => ("TypeScript", "  npm install\n", "tsc + jco", "  npm run build\n".into()),
                _ => unreachable!(),
            };
            print!(
                "  You can develop, build, sign, and run your {lang} WASM plugin with:

{cd_line}{pre}  cordis dev                       # auto-rebuilds & signs with an ephemeral ML-DSA-65 dev key
  cordis keygen
  cordis build --release --sign-key ./cordis.ml-dsa-65.sk
  cordis run --trust-key ./cordis.ml-dsa-65.pk
  # or build and sign manually with {tool}:
{manual}  cordis sign-wasm ./build/{crate_ident}.wasm --key ./cordis.ml-dsa-65.sk{name_flag}
  cordis verify-wasm ./build/{crate_ident}.wasm --trust-key ./cordis.ml-dsa-65.pk{name_flag}

"
            );
        }
    }
}
