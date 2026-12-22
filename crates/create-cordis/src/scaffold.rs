use std::io::{self, BufRead, Write};
use std::{error::Error, fs, path::Path, process::Command};

use crate::*;

type Res<T = ()> = Result<T, Box<dyn Error>>;
type StrRes = Result<(), String>;
const NO_GIT: &str = "requested `--git`, but `git` was not found on PATH; omit `--git`";

#[doc(hidden)]
pub enum TargetState {
    NotFound,
    EmptyDir,
    NonEmptyDir,
    File,
}

pub fn run_scaffold(o: ScaffoldOptions, raw: &[String], cwd: &Path) -> i32 {
    run_scaffold_with_reader(o, raw, cwd, &mut io::stdin().lock())
}
pub fn run_scaffold_with_args(o: ScaffoldOptions, a: CreateArgs, cwd: &Path) -> i32 {
    status(run_inner(o, a, cwd, &mut io::stdin().lock()))
}
#[doc(hidden)]
pub fn run_scaffold_with_reader<R: BufRead>(
    o: ScaffoldOptions,
    raw: &[String],
    cwd: &Path,
    r: &mut R,
) -> i32 {
    match try_parse_args(raw) {
        Ok(a) => status(run_inner(o, a, cwd, r)),
        Err(e) => status(Err(
            format!("{e}\nFor more information, try '--help'.").into()
        )),
    }
}
fn status(res: Res) -> i32 {
    let Err(e) = res else {
        return 0;
    };
    eprintln!("error {e}");
    1
}
fn prompt<R: BufRead>(msg: &str, eof: &str, r: &mut R) -> Res<String> {
    print!("{msg}");
    let _ = io::stdout().flush();
    let mut s = String::new();
    (r.read_line(&mut s)? > 0)
        .then_some(s)
        .ok_or_else(|| eof.into())
}

fn run_inner<R: BufRead>(o: ScaffoldOptions, a: CreateArgs, cwd: &Path, r: &mut R) -> Res {
    use BuiltinTemplate::*;
    use TargetState::*;
    if a.help || a.version {
        let msg = if a.help {
            format_help(Some(&o.name))
        } else {
            o.version
        };
        println!("{msg}");
        return Ok(());
    }
    if a.forced && a.ignore_existing {
        return Err("cannot use --forced and --ignore-existing together".into());
    }
    println!("\n  create {}  v{}\n", o.name, o.version);
    let def = format!("{}-app", if o.name.is_empty() { "cordis" } else { &o.name });
    let name = match &a.project {
        Some(p) => p.clone(),
        None if a.yes => def,
        None => {
            let l = prompt(&format!("Project name ({def}): "), "pass name or --yes", r)?;
            Some(l.trim())
                .filter(|s| !s.is_empty())
                .map_or(def, str::to_owned)
        }
    };
    if name.is_empty() || name.bytes().any(|b| b == 0) {
        return Err("invalid project name".into());
    }
    let root = if name == "." {
        cwd.into()
    } else {
        cwd.join(&name)
    };
    let proj = root.file_name().and_then(|s| s.to_str()).unwrap_or(&name);
    let tpl = pick_tpl(&a, &o, r)?;
    let st = match fs::symlink_metadata(&root) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => NotFound,
        Err(e) => return Err(e.into()),
        Ok(m) if m.is_symlink() => return Err("refusing symlink target".into()),
        Ok(m) if m.is_dir() => {
            let mut it = fs::read_dir(&root)?;
            let ne = it.any(|e| e.map_or(true, |e| !e.file_name().eq_ignore_ascii_case(".git")));
            if ne { NonEmptyDir } else { EmptyDir }
        }
        Ok(_) => File,
    };
    let ign = match st {
        File if a.ignore_existing => return Err("not a directory; --ignore-existing".into()),
        File if a.yes && !a.forced && !a.dry_run => {
            return Err("not a directory; pass --forced".into());
        }
        NonEmptyDir if a.forced => {
            ensure_safe_overwrite_target(&root, cwd, proj)?;
            false
        }
        NonEmptyDir if a.ignore_existing => true,
        NonEmptyDir if a.yes => return Err("is not empty; --forced or --ignore-existing".into()),
        NotFound | EmptyDir => false,
        _ if a.forced || a.dry_run => false,
        File => {
            let q = "Remove existing files and continue? (Y/n) ";
            let s = prompt(q, "pass --forced", r)?;
            match s.trim().to_ascii_lowercase().as_str() {
                "" | "y" | "yes" => false,
                _ => return Ok(()),
            }
        }
        NonEmptyDir => {
            println!(
                "  Target directory \"{proj}\" is not empty.\n  1) Cancel operation\n  2) Remove existing files and continue\n  3) Ignore files and continue"
            );
            loop {
                let q = "Select an action [1-3] (1): ";
                let s = prompt(q, "pass --forced or --ignore-existing", r)?;
                match s.trim().to_ascii_lowercase().as_str() {
                    "" | "1" | "cancel" | "c" | "n" | "no" => return Ok(()),
                    "2" | "remove" | "overwrite" | "y" | "yes" => break false,
                    "3" | "ignore" | "ignore-existing" | "i" => break true,
                    _ => eprintln!("Invalid selection."),
                }
            }
        }
    };
    let git_ok = !a.git
        || Command::new("git")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
    if a.dry_run {
        let act = match st {
            NonEmptyDir if a.forced => "overwrite non-empty directory",
            NonEmptyDir if a.ignore_existing => "scaffold ignoring existing files",
            _ => "scaffold",
        };
        let tn = tpl.name();
        println!(
            "  Dry run (no files will be modified)\n  Target action: {act} \"{proj}\"\n  Template: {tn} (built-in offline)\n  Planned files:"
        );
        let pre = if name == "." { "" } else { proj };
        let sep = if name == "." { "" } else { "/" };
        for f in tpl.files() {
            validate_template_rel_path(f.path)?;
            println!("    - {pre}{sep}{}", f.path);
        }
        if a.git {
            let g = if git_ok { "git init" } else { "unavailable\n" };
            println!("  Planned git: {g}");
        }
        return if git_ok { Ok(()) } else { Err(NO_GIT.into()) };
    }
    if !git_ok {
        return Err(NO_GIT.into());
    }
    prepare_dir(&root, cwd, proj, &st, ign)?;
    println!("  Scaffolding {} project in {proj} ...", tpl.name());
    write_template_files(&root, proj, tpl, ign)?;
    println!("  Done.\n");
    if a.git {
        println!("  Initializing git repository ...");
        let mut cmd = Command::new("git");
        let out = cmd.arg("init").current_dir(&root).output()?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().into());
        }
        println!("  Done.\n");
    }
    let rel = root
        .strip_prefix(cwd)
        .ok()
        .filter(|p| !p.as_os_str().is_empty());
    let cd = rel.map_or(String::new(), |p| format!("  cd {}\n", p.display()));
    let cargo = to_valid_cargo_name(proj);
    let id = cargo.replace('-', "_");
    let flag = (cargo != id).then(|| format!(" --plugin-name {cargo}"));
    let flag = flag.as_deref().unwrap_or("");
    match tpl {
        RustApp => print!(
            "  You can build and run it with:\n\n{cd}  cargo check\n  cargo test\n  cargo run\n  cordis check\n  cordis doctor\n  cordis run\n\n"
        ),
        WasmPlugin => print!(
            "  Next steps:\n\n{cd}  cargo test\n  cordis dev\n  cordis check\n  cordis doctor\n  cordis keygen\n  cordis build --release --sign-key ./cordis.ml-dsa-65.sk\n  cordis run --trust-key ./cordis.ml-dsa-65.pk\n  cordis run --wasm ./target/wasm32-wasip2/release/{id}.wasm --trust-key ./cordis.ml-dsa-65.pk\n\n"
        ),
        _ => print!(
            "  Next steps:\n\n{cd}  cordis dev\n  cordis keygen\n  cordis build --release --sign-key ./cordis.ml-dsa-65.sk\n  cordis run --trust-key ./cordis.ml-dsa-65.pk\n  cordis sign-wasm ./build/{id}.wasm --key ./cordis.ml-dsa-65.sk{flag}\n  cordis verify-wasm ./build/{id}.wasm --trust-key ./cordis.ml-dsa-65.pk{flag}\n\n"
        ),
    }
    Ok(())
}

#[doc(hidden)]
pub fn ensure_safe_overwrite_target(root: &Path, cwd: &Path, proj: &str) -> StrRes {
    let cr = fs::canonicalize(root).map_err(|e| e.to_string())?;
    let cc = fs::canonicalize(cwd).map_err(|e| e.to_string())?;
    (!cc.starts_with(&cr))
        .then_some(())
        .ok_or_else(|| format!("refusing ancestor directory \"{proj}\""))
}

#[doc(hidden)]
pub fn prepare_dir(r: &Path, cwd: &Path, p: &str, st: &TargetState, ign: bool) -> StrRes {
    use TargetState::*;
    (|| -> Res {
        match st {
            NotFound => fs::create_dir_all(r)?,
            File => {
                fs::remove_file(r)?;
                fs::create_dir_all(r)?;
            }
            NonEmptyDir if !ign => {
                ensure_safe_overwrite_target(r, cwd, p)?;
                for e in fs::read_dir(r)? {
                    let e = e?;
                    if !e.file_name().eq_ignore_ascii_case(".git") {
                        let p = e.path();
                        let is_d = e.file_type()?.is_dir();
                        if is_d {
                            fs::remove_dir_all(&p)
                        } else {
                            fs::remove_file(&p)
                        }?;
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
pub fn write_template_files(root: &Path, proj: &str, tpl: BuiltinTemplate, ign: bool) -> StrRes {
    let mut log = Vec::new();
    let res = (|| -> Res {
        let cargo = to_valid_cargo_name(proj);
        let id = cargo.replace('-', "_");
        for f in tpl.files() {
            let rel = validate_template_rel_path(f.path)?;
            let mut cur = root.to_path_buf();
            for c in rel.parent().into_iter().flat_map(Path::components) {
                cur.push(c);
                match fs::symlink_metadata(&cur) {
                    Ok(m) if m.is_symlink() => return Err("refusing symlinked directory".into()),
                    Ok(m) if !m.is_dir() => return Err("expected directory".into()),
                    Ok(_) => {}
                    Err(_) => {
                        fs::create_dir(&cur)?;
                        log.push((cur.clone(), true));
                    }
                }
            }
            let t = root.join(&rel);
            match fs::symlink_metadata(&t) {
                Ok(m) if m.is_symlink() => return Err("refusing symlink".into()),
                Ok(m) if ign && m.is_file() => continue,
                Ok(_) if ign => return Err("expected file".into()),
                _ => {}
            }
            let b = f.contents.replace("{{project_name}}", &cargo);
            fs::write(&t, b.replace("{{crate_name}}", &id))?;
            log.push((t, false));
        }
        Ok(())
    })();
    if res.is_err() {
        for (p, dir) in log.iter().rev() {
            let _ = if *dir {
                fs::remove_dir(p)
            } else {
                fs::remove_file(p)
            };
        }
    }
    res.map_err(|e| e.to_string())
}

fn pick_tpl<R: BufRead>(a: &CreateArgs, o: &ScaffoldOptions, r: &mut R) -> Res<BuiltinTemplate> {
    let t = a.template.as_deref().unwrap_or("").trim();
    if !t.is_empty() {
        return BuiltinTemplate::from_name(t)
            .ok_or_else(|| format_unknown_template_error(t).into());
    }
    if a.yes {
        return Ok(BuiltinTemplate::from_name(&o.template).unwrap_or(BuiltinTemplate::RustApp));
    }
    println!("Select a template:");
    for (i, &t) in BUILTIN_TEMPLATES.iter().enumerate() {
        println!("  {}) {:<18} - {}", i + 1, t.name(), t.description());
    }
    let eof = format!("pass --template <{SUPPORTED_TEMPLATE_NAMES}> or --yes");
    loop {
        let raw = prompt("Template [1-8 or name] (rust-app): ", &eof, r)?;
        let t = raw.trim();
        if t.is_empty() {
            return Ok(BuiltinTemplate::RustApp);
        }
        let idx = t.parse::<usize>().unwrap_or(0).wrapping_sub(1);
        if let Some(tpl) = BUILTIN_TEMPLATES
            .get(idx)
            .copied()
            .or_else(|| BuiltinTemplate::from_name(t))
        {
            return Ok(tpl);
        }
        eprintln!("Invalid template selection.");
    }
}
