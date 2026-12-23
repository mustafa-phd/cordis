//! Offline Rust and WASM scaffolder for Cordis applications and plugins.

use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TemplateFile {
    pub path: &'static str,
    pub contents: &'static str,
}

const fn tf(path: &'static str, contents: &'static str) -> TemplateFile {
    TemplateFile { path, contents }
}

pub const CANONICAL_CORDIS_PLUGIN_WIT: &str =
    include_str!("../../cordis-package-wasm/wit/v0_2_0/cordis-plugin.wit");
pub const SUPPORTED_TEMPLATE_NAMES: &str = "rust-app, wasm-plugin, wasm-plugin-c, wasm-plugin-cpp, wasm-plugin-go, wasm-plugin-python, wasm-plugin-js, wasm-plugin-ts";

macro_rules! f {
    (wit) => {
        tf("wit/cordis-plugin.wit", CANONICAL_CORDIS_PLUGIN_WIT)
    };
    ($p:literal => $s:literal) => {
        tf($p, include_str!(concat!("../templates/", $s)))
    };
}

macro_rules! define_templates {
    ($( $v:ident, $n:literal, $d:expr, [ $($files:expr),+ ] );+ $(;)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        pub enum BuiltinTemplate { $($v),+ }
        pub const BUILTIN_TEMPLATES: &[BuiltinTemplate] = &[$(BuiltinTemplate::$v),+];
        const META: &[(&str, &str, &[TemplateFile])] = &[$(($n, $d, &[$($files),+])),+];
        impl BuiltinTemplate {
            pub fn from_name(n: &str) -> Option<Self> { match n { $($n => Some(Self::$v),)+ _ => None } }
            pub const fn name(self) -> &'static str { META[self as usize].0 }
            pub const fn description(self) -> &'static str { META[self as usize].1 }
            pub const fn files(self) -> &'static [TemplateFile] { META[self as usize].2 }
        }
    };
}

define_templates! {
    RustApp, "rust-app", "Cordis Rust app (cordis-core, cordis-server, ntex, tokio, serde, futures-util, postcard)", [f!("rust-toolchain.toml" => "rust-app/rust-toolchain.toml"), f!("Cargo.toml" => "rust-app/Cargo.toml.tmpl"), f!("src/lib.rs" => "rust-app/src/lib.rs"), f!("src/main.rs" => "rust-app/src/main.rs"), f!("tests/health_tests.rs" => "rust-app/tests/health_tests.rs"), f!("cordis.yml" => "rust-app/cordis.yml"), f!(".gitignore" => "rust-app/gitignore.tmpl"), f!("README.md" => "rust-app/README.md")];
    WasmPlugin, "wasm-plugin", "Cordis Rust WASM Component Model plugin (cordis:plugin@0.2.0, cordis-package-sdk, wasm32-wasip2, postcard)", [f!("rust-toolchain.toml" => "wasm-plugin/rust-toolchain.toml"), f!("Cargo.toml" => "wasm-plugin/Cargo.toml.tmpl"), f!("cordis.yml" => "wasm-plugin/cordis.yml"), f!("src/lib.rs" => "wasm-plugin/src/lib.rs"), f!("tests/plugin_tests.rs" => "wasm-plugin/tests/plugin_tests.rs"), f!(wit), f!(".gitignore" => "wasm-plugin/gitignore.tmpl"), f!("README.md" => "wasm-plugin/README.md")];
    WasmPluginC, "wasm-plugin-c", "Cordis C WASM Component Model plugin (cordis:plugin@0.2.0, wit-bindgen, wasi-sdk, postcard)", [f!(wit), f!("cordis.yml" => "wasm-plugin-c/cordis.yml"), f!("Makefile" => "wasm-plugin-c/Makefile"), f!("src/plugin.c" => "wasm-plugin-c/src/plugin.c"), f!(".gitignore" => "wasm-plugin-c/gitignore.tmpl"), f!("README.md" => "wasm-plugin-c/README.md")];
    WasmPluginCpp, "wasm-plugin-cpp", "Cordis C++ WASM Component Model plugin (cordis:plugin@0.2.0, wit-bindgen, wasi-sdk clang++, postcard)", [f!(wit), f!("cordis.yml" => "wasm-plugin-cpp/cordis.yml"), f!("Makefile" => "wasm-plugin-cpp/Makefile"), f!("src/plugin.cpp" => "wasm-plugin-cpp/src/plugin.cpp"), f!(".gitignore" => "wasm-plugin-cpp/gitignore.tmpl"), f!("README.md" => "wasm-plugin-cpp/README.md")];
    WasmPluginGo, "wasm-plugin-go", "Cordis Go WASM Component Model plugin (cordis:plugin@0.2.0, TinyGo wasip2, postcard)", [f!(wit), f!("cordis.yml" => "wasm-plugin-go/cordis.yml"), f!("go.mod" => "wasm-plugin-go/go.mod"), f!("main.go" => "wasm-plugin-go/main.go"), f!(".gitignore" => "wasm-plugin-go/gitignore.tmpl"), f!("README.md" => "wasm-plugin-go/README.md")];
    WasmPluginPython, "wasm-plugin-python", "Cordis Python WASM Component Model plugin (cordis:plugin@0.2.0, componentize-py, postcard)", [f!(wit), f!("cordis.yml" => "wasm-plugin-python/cordis.yml"), f!("pyproject.toml" => "wasm-plugin-python/pyproject.toml"), f!("app.py" => "wasm-plugin-python/app.py"), f!(".gitignore" => "wasm-plugin-python/gitignore.tmpl"), f!("README.md" => "wasm-plugin-python/README.md")];
    WasmPluginJs, "wasm-plugin-js", "Cordis JavaScript WASM Component Model plugin (cordis:plugin@0.2.0, jco componentize, postcard)", [f!(wit), f!("cordis.yml" => "wasm-plugin-js/cordis.yml"), f!("package.json" => "wasm-plugin-js/package.json"), f!("src/plugin.js" => "wasm-plugin-js/src/plugin.js"), f!(".gitignore" => "wasm-plugin-js/gitignore.tmpl"), f!("README.md" => "wasm-plugin-js/README.md")];
    WasmPluginTs, "wasm-plugin-ts", "Cordis TypeScript WASM Component Model plugin (cordis:plugin@0.2.0, tsc, jco componentize, postcard)", [f!(wit), f!("cordis.yml" => "wasm-plugin-ts/cordis.yml"), f!("package.json" => "wasm-plugin-ts/package.json"), f!("tsconfig.json" => "wasm-plugin-ts/tsconfig.json"), f!("src/plugin.ts" => "wasm-plugin-ts/src/plugin.ts"), f!(".gitignore" => "wasm-plugin-ts/gitignore.tmpl"), f!("README.md" => "wasm-plugin-ts/README.md")];
}

pub fn to_valid_cargo_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for b in name.trim().bytes().map(|b| b.to_ascii_lowercase()) {
        if b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' {
            out.push(b as char);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    match out.trim_matches(['-', '_']) {
        "" => "cordis-app".into(),
        t if t.as_bytes()[0].is_ascii_digit() => format!("cordis-{t}"),
        t => t.into(),
    }
}

pub fn validate_template_rel_path(p: &str) -> Result<PathBuf, String> {
    let err = || format!("unsafe template path \"{p}\"");
    if p.is_empty() || p.bytes().any(|b| matches!(b, 0 | b'\\')) {
        return Err(err());
    }
    let mut clean = PathBuf::new();
    for c in Path::new(p).components() {
        match c {
            Component::Normal(s) if !s.eq_ignore_ascii_case(".git") => clean.push(s),
            Component::CurDir => {}
            _ => return Err(err()),
        }
    }
    (!clean.as_os_str().is_empty())
        .then_some(clean)
        .ok_or_else(err)
}

pub fn format_unknown_template_error(tpl: &str) -> String {
    let q = tpl.to_ascii_lowercase();
    let (qb, mut best) = (q.as_bytes(), (usize::MAX, ""));
    for &t in BUILTIN_TEMPLATES {
        let nb = t.name().as_bytes();
        let mut v: Vec<usize> = (0..=nb.len()).collect();
        for (i, &x) in qb.iter().enumerate() {
            let (mut prev, _) = (i, v[0] = i + 1);
            for (j, &y) in nb.iter().enumerate() {
                let c = (v[j + 1] + 1).min(v[j] + 1).min(prev + usize::from(x != y));
                prev = std::mem::replace(&mut v[j + 1], c);
            }
        }
        let d = v[nb.len()];
        if qb.len() >= 2 && d <= ((qb.len().max(nb.len()) * 2) / 5).clamp(1, 3) && d < best.0 {
            best = (d, t.name());
        }
    }
    let h = (!best.1.is_empty()).then(|| format!(" Did you mean \"{}\"? ", best.1));
    let sep = h.as_deref().unwrap_or(" ");
    format!("unknown template \"{tpl}\".{sep}Supported templates: {SUPPORTED_TEMPLATE_NAMES}")
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateArgs {
    pub dry_run: bool,
    pub forced: bool,
    pub ignore_existing: bool,
    pub git: bool,
    pub template: Option<String>,
    pub yes: bool,
    pub project: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScaffoldOptions {
    pub name: String,
    pub version: String,
    pub template: String,
}

impl Default for ScaffoldOptions {
    fn default() -> Self {
        Self {
            name: "cordis".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            template: "rust-app".into(),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::io::{self, BufRead, Write};
    use std::{error::Error, fs, path::Path, process::Command};

    use super::*;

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

    pub fn run_scaffold_with_args(o: ScaffoldOptions, a: CreateArgs, cwd: &Path) -> i32 {
        status(run_inner(o, a, cwd, &mut io::stdin().lock()))
    }

    #[doc(hidden)]
    pub fn run_scaffold_with_args_reader<R: BufRead>(
        o: ScaffoldOptions,
        a: CreateArgs,
        cwd: &Path,
        r: &mut R,
    ) -> i32 {
        status(run_inner(o, a, cwd, r))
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
        if a.forced && a.ignore_existing {
            return Err("cannot use --force and --ignore-existing together".into());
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
                let ne =
                    it.any(|e| e.map_or(true, |e| !e.file_name().eq_ignore_ascii_case(".git")));
                if ne { NonEmptyDir } else { EmptyDir }
            }
            Ok(_) => File,
        };
        let ign = match st {
            File if a.ignore_existing => return Err("not a directory; --ignore-existing".into()),
            File if a.yes && !a.forced && !a.dry_run => {
                return Err("not a directory; pass --force".into());
            }
            NonEmptyDir if a.forced => {
                ensure_safe_overwrite_target(&root, cwd, proj)?;
                false
            }
            NonEmptyDir if a.ignore_existing => true,
            NonEmptyDir if a.yes => {
                return Err("is not empty; --force or --ignore-existing".into());
            }
            NotFound | EmptyDir => false,
            _ if a.forced || a.dry_run => false,
            File => {
                let q = "Remove existing files and continue? (Y/n) ";
                let s = prompt(q, "pass --force", r)?;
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
                    let s = prompt(q, "pass --force or --ignore-existing", r)?;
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
        let (sk, pk) = (
            crate::config::DEFAULT_SECRET_KEY_PATH,
            crate::config::DEFAULT_PUBLIC_KEY_PATH,
        );
        match tpl {
            RustApp => print!(
                "  You can build and run it with:\n\n{cd}  cargo check\n  cargo test\n  cargo run\n  cordis check\n  cordis doctor\n  cordis run\n\n"
            ),
            WasmPlugin => print!(
                "  Next steps:\n\n{cd}  cargo test\n  cordis dev\n  cordis check\n  cordis doctor\n  cordis keygen\n  cordis build --release --sign-key {sk}\n  cordis run --trust-key {pk}\n  cordis run --wasm ./target/wasm32-wasip2/release/{id}.wasm --trust-key {pk}\n\n"
            ),
            _ => print!(
                "  Next steps:\n\n{cd}  cordis dev\n  cordis keygen\n  cordis build --release --sign-key {sk}\n  cordis run --trust-key {pk}\n  cordis sign-wasm ./build/{id}.wasm --key {sk}{flag}\n  cordis verify-wasm ./build/{id}.wasm --trust-key {pk}{flag}\n\n"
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
    pub fn write_template_files(
        root: &Path,
        proj: &str,
        tpl: BuiltinTemplate,
        ign: bool,
    ) -> StrRes {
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
                        Ok(m) if m.is_symlink() => {
                            return Err("refusing symlinked directory".into());
                        }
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

    fn pick_tpl<R: BufRead>(
        a: &CreateArgs,
        o: &ScaffoldOptions,
        r: &mut R,
    ) -> Res<BuiltinTemplate> {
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
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::{
    TargetState, ensure_safe_overwrite_target, prepare_dir, run_scaffold_with_args,
    run_scaffold_with_args_reader, write_template_files,
};
