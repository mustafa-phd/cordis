//! Polyglot WASM plugin builder, source-watch filtering (`GlobMatcher` + `load_workspace_manifests`),
//! atomic artifact staging, and `cordis dev` loop sharing `WatchDebouncer`.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::include::parse_yaml;
use cordis_core::integrity::MlDsa65SecretKey;
use cordis_fs::{Fs, GlobMatcher, LocalFs, WatchFilter, WatchOptions};
use cordis_package_wasm::{WasmSignatureEnvelope, validate_wasm_component_header};
use tokio::process::Command;
use tokio::sync::{Semaphore, mpsc};
use url::Url;

use crate::cli::{BuildOptions, DevOptions};
pub use crate::config::BuildRunOptions;
use crate::config::{
    DEFAULT_WIT_WORLD, PluginBuildConfig, PluginPolicyError, PluginToolchain, SignalKind,
    extract_plugin_builds, validate_secret_key_permissions, validate_wit_world,
};
use crate::env_loader::is_dangerous_env_key;
#[cfg(feature = "hmr")]
use crate::hmr::{HmrConfig, HmrHttpControl, WasmHmr, loopback_bind_addr};
use crate::integrity::load_secret_key;
use crate::worker::{NativeRuntime, WatchDebouncer, build_logger};

type Result<T> = std::result::Result<T, BuildError>;

/// Directory names excluded from source watching by default (including `"gen"` for C/C++ bindings).
pub const DEFAULT_IGNORED_WATCH_DIRS: &[&str] = &[
    "target",
    "node_modules",
    ".git",
    ".hg",
    ".svn",
    "dist",
    "build",
    "out",
    "gen",
    "__pycache__",
    ".venv",
    "venv",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
];
const MAX_PLUGIN_MANIFESTS: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildError {
    Policy(PluginPolicyError),
    Message(String),
}
impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(e) => write!(f, "{e}"),
            Self::Message(m) => f.write_str(m),
        }
    }
}
impl std::error::Error for BuildError {}
impl From<PluginPolicyError> for BuildError {
    fn from(e: PluginPolicyError) -> Self {
        Self::Policy(e)
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedPluginBuild {
    pub id: String,
    pub source_dir: PathBuf,
    pub toolchain: PluginToolchain,
    pub sign_key_path: Option<PathBuf>,
    pub watch_ignore: Vec<String>,
    pub ignore_dirs: Vec<String>,
    pub watch_extensions: Vec<String>,
    pub output_path: PathBuf,
    pub artifact_path: Option<PathBuf>,
    pub command_steps: Vec<Vec<String>>,
    pub uses_default_cargo: bool,
    pub uses_preset_build: bool,
    pub target: String,
    pub world: String,
    pub release: bool,
}

#[derive(Debug, Clone)]
pub struct PluginBuildSuccess {
    pub id: String,
    pub output_path: PathBuf,
    pub bytes: usize,
    pub duration_ms: u64,
    pub signed: bool,
}

#[derive(Debug, Clone, Default)]
pub struct BuildSummary {
    pub outcomes: Vec<PluginBuildOutcome>,
}
impl ResolvedPluginBuild {
    pub fn command_steps(&self) -> &[Vec<String>] {
        &self.command_steps
    }
}
#[derive(Debug, Clone)]
pub enum PluginBuildOutcome {
    Success(PluginBuildSuccess),
    Failed { id: String, error: BuildError },
}
impl BuildSummary {
    pub fn all_succeeded(&self) -> bool {
        self.outcomes
            .iter()
            .all(|o| matches!(o, PluginBuildOutcome::Success(_)))
    }
}

fn argv(s: &str) -> Vec<String> {
    s.split_whitespace().map(ToString::to_string).collect()
}
fn bmsg(m: impl fmt::Display) -> BuildError {
    BuildError::Message(m.to_string())
}
fn bctx(ctx: &str, e: impl fmt::Display) -> BuildError {
    BuildError::Message(format!("{ctx}: {e}"))
}
fn tget<'a>(v: &'a toml::Value, a: &str, b: &str) -> Option<&'a toml::Value> {
    v.get(a)?.get(b)
}

pub fn detect_plugin_toolchain(dir: &Path) -> Option<PluginToolchain> {
    use PluginToolchain::*;
    let has = |f: &str| dir.join(f).is_file();
    let by_file: &[(&[&str], PluginToolchain)] = &[
        (&["Cargo.toml"], Rust),
        (&["go.mod"], Go),
        (&["tsconfig.json"], Ts),
        (
            &["pyproject.toml", "app.py", "plugin.py", "main.py"],
            Python,
        ),
    ];
    for &(fs, tc) in by_file {
        if fs.iter().any(|f| has(f)) {
            return Some(tc);
        }
    }
    if has("package.json") {
        return Some(if has("src/index.ts") || has("index.ts") {
            Ts
        } else {
            Js
        });
    }
    let exts: Vec<String> = std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter_map(|e| e.path().extension()?.to_str().map(str::to_ascii_lowercase))
        .collect();
    let ext = |l: &[&str]| exts.iter().any(|e| l.contains(&e.as_str()));
    if has("CMakeLists.txt") {
        return Some(if ext(&["cpp", "cc", "cxx", "hpp"]) {
            Cpp
        } else {
            C
        });
    }
    let by_ext: &[(PluginToolchain, &[&str])] = &[
        (Cpp, &["cpp", "cc", "cxx"]),
        (C, &["c"]),
        (Ts, &["ts"]),
        (Js, &["js", "mjs"]),
        (Python, &["py"]),
        (Go, &["go"]),
    ];
    by_ext.iter().find(|(_, l)| ext(l)).map(|(tc, _)| *tc)
}

pub fn resolve_plugin_toolchain(cfg: Option<PluginToolchain>, dir: &Path) -> PluginToolchain {
    match cfg {
        Some(PluginToolchain::Auto) | None => {
            detect_plugin_toolchain(dir).unwrap_or(PluginToolchain::Rust)
        }
        Some(tc) => tc,
    }
}

fn probe_entry(dir: &Path, exts: &[&str], def: &str) -> String {
    for stem in ["plugin", "main", "index", "lib", "app"] {
        for ext in exts {
            for pfx in ["src/", ""] {
                let c = format!("{pfx}{stem}.{ext}");
                if dir.join(&c).is_file() {
                    return c;
                }
            }
        }
    }
    def.into()
}

pub fn preset_build_steps(
    tc: PluginToolchain,
    dir: &Path,
    target: &str,
    world: &str,
    release: bool,
    output: &Path,
) -> Vec<Vec<String>> {
    let out = output.to_string_lossy().into_owned();
    let wit = ["wit", "wit/world.wit", "../wit"]
        .into_iter()
        .find(|c| dir.join(c).exists())
        .unwrap_or("wit");
    let with_out = |mut v: Vec<String>| {
        v.push(out.clone());
        v
    };
    match tc {
        PluginToolchain::Auto | PluginToolchain::Rust => {
            vec![argv(&format!(
                "cargo build --target {target}{}",
                if release { " --release" } else { "" }
            ))]
        }
        PluginToolchain::C => {
            let entry = probe_entry(dir, &["c"], "src/plugin.c");
            let mut step = vec!["clang".into(), "--target=wasm32-wasip2".into()];
            if let Ok(sdk) = std::env::var("WASI_SDK_PATH") {
                let sysroot = PathBuf::from(sdk).join("share/wasi-sysroot");
                if sysroot.is_dir() {
                    step.push(format!("--sysroot={}", sysroot.display()));
                }
            }
            step.push(if release { "-O2" } else { "-O0" }.into());
            step.extend(argv("-mexec-model=reactor -Igen"));
            step.push(entry);
            step.extend(argv("gen/plugin.c gen/plugin_component_type.o -o"));
            vec![
                argv(&format!(
                    "wit-bindgen c --world {world} --out-dir gen {wit}"
                )),
                with_out(step),
            ]
        }
        PluginToolchain::Cpp => {
            let entry = probe_entry(dir, &["cpp", "cc", "cxx"], "src/plugin.cpp");
            let world_stem = world.replace('-', "_");
            let opt = if release { "-O2" } else { "-O0" };
            let sysroot = std::env::var("WASI_SDK_PATH")
                .ok()
                .map(|sdk| PathBuf::from(sdk).join("share/wasi-sysroot"))
                .filter(|p| p.is_dir())
                .map(|p| format!("--sysroot={}", p.display()));

            let mut cc_step = vec!["clang".into(), "--target=wasm32-wasip2".into()];
            if let Some(ref sr) = sysroot {
                cc_step.push(sr.clone());
            }
            cc_step.push(opt.into());
            cc_step.extend(argv(&format!(
                "-Igen -c gen/{world_stem}.c -o gen/{world_stem}.o"
            )));

            let mut cxx_step = vec!["clang++".into(), "--target=wasm32-wasip2".into()];
            if let Some(sr) = sysroot {
                cxx_step.push(sr);
            }
            cxx_step.push("-std=c++20".into());
            cxx_step.push(opt.into());
            cxx_step.extend(argv("-mexec-model=reactor -Igen"));
            cxx_step.push(entry);
            cxx_step.extend(argv(&format!(
                "gen/{world_stem}.o gen/{world_stem}_component_type.o -o"
            )));

            vec![
                argv(&format!(
                    "wit-bindgen c --world {world} --out-dir gen {wit}"
                )),
                cc_step,
                with_out(cxx_step),
            ]
        }
        PluginToolchain::Go => {
            let mut c = with_out(argv(&format!(
                "tinygo build -target=wasip2 --wit-package {wit} --wit-world {world} -o"
            )));
            c.push(".".into());
            vec![
                argv(&format!(
                    "wit-bindgen-go generate --world {world} --out internal/gen {wit}"
                )),
                c,
            ]
        }
        PluginToolchain::Python => {
            let e = probe_entry(dir, &["py"], "app.py");
            let m = Path::new(&e)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("app");
            vec![with_out(argv(&format!(
                "componentize-py -d {wit} -w {world} componentize {m} -o"
            )))]
        }
        PluginToolchain::Js => {
            let mut c = argv("jco componentize");
            c.push(probe_entry(dir, &["js", "mjs"], "src/index.js"));
            c.extend(argv(&format!("--wit {wit} --world-name {world} -o")));
            vec![with_out(c)]
        }
        PluginToolchain::Ts => {
            let entry = probe_entry(dir, &["ts"], "src/plugin.ts");
            let stem = Path::new(&entry)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("plugin");
            vec![
                vec!["tsc".into()],
                with_out(argv(&format!(
                    "jco componentize dist/{stem}.js --wit {wit} --world-name {world} -o"
                ))),
            ]
        }
    }
}

pub fn matches_source_watch_path_with_filters(
    rel_path: &str,
    tc: PluginToolchain,
    extra_ext: &[String],
    extra_ignore: &HashSet<String>,
    ignore_matcher: Option<&GlobMatcher>,
) -> bool {
    let norm = rel_path.replace('\\', "/");
    let t = norm.trim_start_matches("./").trim_start_matches('/');
    if t.is_empty()
        || t.split('/')
            .any(|s| DEFAULT_IGNORED_WATCH_DIRS.contains(&s) || extra_ignore.contains(s))
        || ignore_matcher.is_some_and(|m| m.is_match(t))
    {
        return false;
    }
    let (names, exts): (&[&str], &[&str]) = match tc {
        PluginToolchain::Auto | PluginToolchain::Rust => {
            (&["Cargo.toml", "Cargo.lock"], &["rs", "toml", "wit"])
        }
        PluginToolchain::C => (&["CMakeLists.txt", "Makefile"], &["c", "h", "wit"]),
        PluginToolchain::Cpp => (
            &["CMakeLists.txt", "Makefile"],
            &["cpp", "cc", "cxx", "hpp", "h", "wit"],
        ),
        PluginToolchain::Go => (&["go.mod", "go.sum"], &["go", "mod", "sum", "wit"]),
        PluginToolchain::Python => (&["pyproject.toml"], &["py", "toml", "wit"]),
        PluginToolchain::Js => (
            &["package.json", "tsconfig.json"],
            &["js", "mjs", "cjs", "json", "wit"],
        ),
        PluginToolchain::Ts => (
            &["package.json", "tsconfig.json"],
            &["ts", "mts", "js", "json", "wit"],
        ),
    };
    let p = Path::new(t);
    if p.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| names.contains(&n))
    {
        return true;
    }
    p.extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .is_some_and(|ext| {
            exts.contains(&ext.as_str())
                || extra_ext
                    .iter()
                    .any(|e| e.trim().trim_start_matches('.').eq_ignore_ascii_case(&ext))
        })
}

pub fn try_source_watch_filter(
    tc: PluginToolchain,
    extra_ext: Vec<String>,
    extra_ignore: HashSet<String>,
    watch_ignore: &[String],
) -> Result<WatchFilter> {
    let m = (!watch_ignore.is_empty())
        .then(|| {
            GlobMatcher::try_new(watch_ignore).map_err(|e| bctx("invalid watch_ignore glob", e))
        })
        .transpose()?;
    Ok(WatchFilter::Predicate(Arc::new(move |rel: &str, _| {
        matches_source_watch_path_with_filters(rel, tc, &extra_ext, &extra_ignore, m.as_ref())
    })))
}

fn collect_local_path_deps(parsed: &toml::Value, out: &mut Vec<(String, String)>) {
    let mut push = |t: &toml::Table, pfx: &str| {
        for (n, v) in t {
            if let Some(dp) = v.get("path").and_then(toml::Value::as_str) {
                out.push((format!("{pfx} `{n}`"), dp.to_string()));
            }
        }
    };
    let secs = ["dependencies", "dev-dependencies", "build-dependencies"];
    for s in secs {
        if let Some(t) = parsed.get(s).and_then(toml::Value::as_table) {
            push(t, s);
        }
    }
    if let Some(t) = tget(parsed, "workspace", "dependencies").and_then(toml::Value::as_table) {
        push(t, "workspace.dependencies");
    }
    if let Some(targets) = parsed.get("target").and_then(toml::Value::as_table) {
        for (cfg, v) in targets {
            for s in secs {
                if let Some(t) = v.get(s).and_then(toml::Value::as_table) {
                    push(t, &format!("target.{cfg}.{s}"));
                }
            }
        }
    }
    if let Some(patches) = parsed.get("patch").and_then(toml::Value::as_table) {
        for (src, v) in patches {
            if let Some(t) = v.as_table() {
                push(t, &format!("patch.{src}"));
            }
        }
    }
    if let Some(t) = parsed.get("replace").and_then(toml::Value::as_table) {
        push(t, "replace");
    }
}

fn check_no_cargo_config(dir: &Path, lbl: &str, pol: &impl Fn(String) -> BuildError) -> Result<()> {
    if std::fs::symlink_metadata(dir.join(".cargo")).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(pol(format!("forbidden symlinked `.cargo` in {lbl}")));
    }
    for rel in [".cargo/config.toml", ".cargo/config"] {
        if std::fs::symlink_metadata(dir.join(rel)).is_ok() {
            return Err(pol(format!("forbidden Cargo config `{rel}` in {lbl}")));
        }
    }
    Ok(())
}

fn load_workspace_manifests(
    root: &Path,
    parsed: &toml::Value,
    members: &[String],
    pol: &impl Fn(String) -> BuildError,
) -> Result<Vec<PathBuf>> {
    let matcher =
        GlobMatcher::try_new(members).map_err(|e| pol(format!("invalid workspace glob: {e}")))?;
    let excludes: Vec<String> = tget(parsed, "workspace", "exclude")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(toml::Value::as_str)
        .map(ToString::to_string)
        .collect();
    let ex_m = (!excludes.is_empty())
        .then(|| GlobMatcher::try_new(&excludes))
        .transpose()
        .map_err(|e| pol(format!("invalid workspace exclude glob: {e}")))?;
    let excluded = |rel: &str| {
        ex_m.as_ref().is_some_and(|ex| {
            ex.is_match(rel) || rel.match_indices('/').any(|(i, _)| ex.is_match(&rel[..i]))
        })
    };
    let (mut dirs, mut has_glob) = (Vec::new(), false);
    for raw in members {
        if raw.contains(['*', '?', '[']) {
            has_glob = true;
            continue;
        }
        let rel = raw.trim_start_matches("./").trim_end_matches('/');
        if !excluded(rel) {
            let p = root.join(raw);
            if !p.join("Cargo.toml").is_file() {
                return Err(pol(format!("workspace member `{raw}` missing Cargo.toml")));
            }
            dirs.push(p);
        }
    }
    if has_glob {
        let (mut seen, mut stack) = (HashSet::new(), vec![(String::new(), root.to_path_buf())]);
        while let Some((rel, dir)) = stack.pop() {
            let canon = std::fs::canonicalize(&dir)
                .map_err(|e| pol(format!("workspace dir `{}` unreadable: {e}", dir.display())))?;
            if !canon.starts_with(root) {
                return Err(pol(format!(
                    "workspace member `{}` escapes plugin root",
                    dir.display()
                )));
            }
            if !seen.insert(canon) {
                continue;
            }
            if !rel.is_empty() && matcher.is_match(&rel) && dir.join("Cargo.toml").is_file() {
                dirs.push(dir.clone());
            }
            for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                let Some(name) = e.file_name().to_str().map(ToOwned::to_owned) else {
                    continue;
                };
                if DEFAULT_IGNORED_WATCH_DIRS.contains(&name.as_str()) {
                    continue;
                }
                let next = if rel.is_empty() {
                    name
                } else {
                    format!("{rel}/{name}")
                };
                if !excluded(&next) && e.path().is_dir() {
                    stack.push((next, e.path()));
                }
            }
        }
    }
    Ok(dirs)
}

/// Fail-closed pre-build gate for Rust plugin sources, reusing `GlobMatcher` and
/// `load_workspace_manifests` while enforcing symlink and path-traversal containment.
pub fn validate_rust_plugin_source(dir: &Path, id: &str) -> Result<()> {
    let pol = |reason: String| {
        BuildError::Policy(PluginPolicyError {
            path: format!("{id} ({})", dir.display()),
            reason,
        })
    };
    let root = std::fs::canonicalize(dir)
        .map_err(|e| pol(format!("cannot canonicalize source dir: {e}")))?;
    if !root.is_dir() {
        return Err(pol("source path is not a directory".into()));
    }
    let home = std::env::var_os("HOME").and_then(|h| std::fs::canonicalize(h).ok());
    for anc in root.ancestors().skip(1) {
        if home.as_deref() == Some(anc) {
            break;
        }
        check_no_cargo_config(anc, &format!("ancestor `{}`", anc.display()), &pol)?;
    }
    let inside = |t: &Path, lbl: &str| -> Result<PathBuf> {
        let c = std::fs::canonicalize(t).map_err(|e| pol(format!("{lbl} unreadable: {e}")))?;
        if !c.starts_with(&root) {
            return Err(pol(format!("{lbl} escapes plugin root")));
        }
        Ok(c)
    };
    let (mut visited, mut queue) = (HashSet::new(), VecDeque::from([root.clone()]));
    while let Some(cdir) = queue.pop_front() {
        if !visited.insert(cdir.clone()) {
            continue;
        }
        if visited.len() > MAX_PLUGIN_MANIFESTS {
            return Err(pol(format!("exceeds {MAX_PLUGIN_MANIFESTS} manifests")));
        }
        let lbl = format!("crate `{}`", cdir.display());
        if !cdir.starts_with(&root) {
            return Err(pol(format!("{lbl} escapes plugin root")));
        }
        check_no_cargo_config(&cdir, &lbl, &pol)?;
        if std::fs::symlink_metadata(cdir.join("build.rs")).is_ok() {
            return Err(pol(format!("build.rs is forbidden in {lbl}")));
        }
        let mpath = inside(&cdir.join("Cargo.toml"), &format!("{lbl} Cargo.toml"))?;
        let parsed: toml::Value =
            toml::from_str(&std::fs::read_to_string(&mpath).map_err(|e| pol(e.to_string()))?)
                .map_err(|e| pol(format!("invalid {lbl} Cargo.toml: {e}")))?;
        if tget(&parsed, "package", "build").is_some_and(|b| b.as_bool() != Some(false)) {
            return Err(pol(format!("custom package.build is forbidden in {lbl}")));
        }
        if tget(&parsed, "lib", "proc-macro").and_then(toml::Value::as_bool) == Some(true)
            || tget(&parsed, "lib", "proc_macro").and_then(toml::Value::as_bool) == Some(true)
        {
            return Err(pol(format!("proc-macro crates are forbidden in {lbl}")));
        }
        if let Some(members) = tget(&parsed, "workspace", "members").and_then(toml::Value::as_array)
        {
            let pats: Vec<String> = members
                .iter()
                .map(|v| {
                    let raw = v
                        .as_str()
                        .ok_or_else(|| pol("workspace member must be a string".into()))?;
                    let bad = Path::new(raw).is_absolute()
                        || Path::new(raw).components().any(|c| {
                            matches!(
                                c,
                                Component::ParentDir | Component::RootDir | Component::Prefix(_)
                            )
                        });
                    if bad {
                        Err(pol(format!("workspace member `{raw}` escapes plugin root")))
                    } else {
                        Ok(raw.to_string())
                    }
                })
                .collect::<Result<_>>()?;
            if !pats.is_empty() {
                for md in load_workspace_manifests(&cdir, &parsed, &pats, &pol)? {
                    let c = inside(&md, &format!("workspace member `{}`", md.display()))?;
                    if !visited.contains(&c) {
                        queue.push_back(c);
                    }
                }
            }
        }
        let mut deps = Vec::new();
        collect_local_path_deps(&parsed, &mut deps);
        for (dlbl, dp) in deps {
            let c = inside(&cdir.join(&dp), &dlbl)?;
            if !visited.contains(&c) {
                queue.push_back(c);
            }
        }
    }
    Ok(())
}

pub fn is_allowed_preset_compiler(program: &str) -> bool {
    matches!(
        program,
        "cargo"
            | "tinygo"
            | "wit-bindgen-go"
            | "componentize-py"
            | "jco"
            | "esbuild"
            | "tsc"
            | "wit-bindgen"
            | "clang"
            | "clang++"
    )
}

fn missing_toolchain_hint(program: &str) -> Option<&'static str> {
    match program {
        "jco" => Some("install `jco` on trusted host PATH (e.g. `npm i -g @bytecodealliance/jco`)"),
        "tsc" => Some("install `tsc` on trusted host PATH (e.g. `npm i -g typescript`)"),
        "esbuild" => Some("install `esbuild` on trusted host PATH"),
        _ => None,
    }
}

pub fn validate_polyglot_plugin_source(
    spec: &ResolvedPluginBuild,
    steps: &[Vec<String>],
) -> Result<()> {
    let pol = |r: String| {
        BuildError::Policy(PluginPolicyError {
            path: format!("{} ({})", spec.id, spec.source_dir.display()),
            reason: r,
        })
    };
    for step in steps {
        let Some(prog) = step.first() else {
            return Err(pol("preset build step cannot be empty".into()));
        };
        if prog.contains('/') || prog.contains('\\') || !is_allowed_preset_compiler(prog) {
            return Err(pol(format!(
                "preset build command {prog:?} is not an allowed bare host compiler binary; set an explicit `build: [...]` in cordis.yml for custom tools"
            )));
        }
    }
    let root = std::fs::canonicalize(&spec.source_dir)
        .map_err(|e| pol(format!("cannot canonicalize plugin source dir: {e}")))?;
    if !root.is_dir() {
        return Err(pol("plugin source path is not a directory".into()));
    }
    for rel in [
        "wit",
        "wit/world.wit",
        "cordis-plugin.wit",
        "wit/cordis-plugin.wit",
    ] {
        let cand = spec.source_dir.join(rel);
        if std::fs::symlink_metadata(&cand).is_ok() {
            let c = std::fs::canonicalize(&cand)
                .map_err(|e| pol(format!("WIT path `{rel}` unreadable: {e}")))?;
            if !c.starts_with(&root) {
                return Err(pol(format!(
                    "WIT path `{rel}` escapes plugin source directory"
                )));
            }
        }
    }
    Ok(())
}

fn atomic_write(dest: &Path, bytes: &[u8], ext: &str) -> Result<()> {
    if let Some(p) = dest.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(p).map_err(|e| bctx("create dir", e))?;
    }
    let tmp = dest.with_extension(ext);
    std::fs::write(&tmp, bytes).map_err(bmsg)?;
    std::fs::rename(&tmp, dest).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        bmsg(e)
    })
}
pub fn atomic_write_wasm(dest: &Path, bytes: &[u8]) -> Result<()> {
    validate_wasm_component_header(Some(dest), bytes)
        .map_err(|e| bctx("invalid WASM component", e))?;
    atomic_write(dest, bytes, "wasm.tmp")
}
pub fn atomic_write_wasm_signature(dest: &Path, env: &WasmSignatureEnvelope) -> Result<PathBuf> {
    let sp = WasmSignatureEnvelope::sidecar_path_for(dest);
    atomic_write(&sp, &env.to_postcard().map_err(bmsg)?, "sig.tmp")?;
    Ok(sp)
}

pub fn resolve_plugin_builds(
    base: &Path,
    cfgs: &[PluginBuildConfig],
    opts: &BuildRunOptions,
) -> Result<Vec<ResolvedPluginBuild>> {
    let join = |p: &str| {
        let pb = PathBuf::from(p);
        if pb.is_absolute() { pb } else { base.join(pb) }
    };
    cfgs.iter()
        .enumerate()
        .map(|(i, c)| {
            c.validate()?;
            let (source_dir, output_path) = (join(&c.source), join(&c.output));
            let tc = resolve_plugin_toolchain(c.toolchain, &source_dir);
            let world = validate_wit_world(
                c.world
                    .as_deref()
                    .or(opts.world.as_deref())
                    .unwrap_or(DEFAULT_WIT_WORLD),
            )
            .map_err(bmsg)?
            .to_string();
            let (steps, def_cargo, preset) = if c.build.is_empty() {
                let st = preset_build_steps(
                    tc,
                    &source_dir,
                    &opts.target,
                    &world,
                    opts.release,
                    &output_path,
                );
                (
                    st,
                    matches!(tc, PluginToolchain::Auto | PluginToolchain::Rust),
                    true,
                )
            } else {
                (vec![c.build.clone()], false, false)
            };
            Ok(ResolvedPluginBuild {
                id: c.id.clone().unwrap_or_else(|| format!("plugin-{i}")),
                source_dir,
                toolchain: tc,
                sign_key_path: c.sign_key.as_deref().or(opts.sign_key.as_deref()).map(join),
                watch_ignore: c.watch_ignore.clone(),
                ignore_dirs: c.ignore_dirs.clone(),
                watch_extensions: c.watch_extensions.clone(),
                output_path,
                artifact_path: c.artifact.as_deref().map(join),
                command_steps: steps,
                uses_default_cargo: def_cargo,
                uses_preset_build: preset,
                target: opts.target.clone(),
                world,
                release: opts.release,
            })
        })
        .collect()
}

pub async fn build_single_plugin_with_signing(
    spec: &ResolvedPluginBuild,
    cli_key: Option<Arc<MlDsa65SecretKey>>,
) -> Result<PluginBuildSuccess> {
    let start = Instant::now();
    if spec.uses_preset_build {
        validate_polyglot_plugin_source(spec, spec.command_steps())?;
    }
    if spec.uses_default_cargo {
        validate_rust_plugin_source(&spec.source_dir, &spec.id)?;
    }
    if let Some(dir) = spec
        .output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        std::fs::create_dir_all(dir).map_err(|e| bctx("create output dir", e))?;
    }
    for step in spec.command_steps() {
        let Some((prog, args)) = step.split_first() else {
            continue;
        };
        let mut cmd = Command::new(prog);
        cmd.args(args).current_dir(&spec.source_dir);
        if spec.uses_preset_build {
            for (k, _) in std::env::vars_os() {
                if let Some(ks) = k.to_str()
                    && is_dangerous_env_key(ks)
                    && !ks.eq_ignore_ascii_case("PATH")
                    && !ks.eq_ignore_ascii_case("TMPDIR")
                {
                    cmd.env_remove(&k);
                }
            }
            if matches!(prog.as_str(), "clang" | "clang++")
                && let Ok(sdk) = std::env::var("WASI_SDK_PATH")
            {
                let bin = PathBuf::from(sdk).join("bin");
                if bin.join(prog).is_file() {
                    let mut ps = vec![bin];
                    if let Some(p) = std::env::var_os("PATH") {
                        ps.extend(std::env::split_paths(&p));
                    }
                    if let Ok(j) = std::env::join_paths(ps) {
                        cmd.env("PATH", j);
                    }
                }
            }
        }
        let out = cmd.output().await.map_err(|e| {
            let hint = (e.kind() == std::io::ErrorKind::NotFound)
                .then(|| missing_toolchain_hint(prog))
                .flatten()
                .map_or(String::new(), |h| format!(" ({h})"));
            bmsg(format!("spawn `{prog}`: {e}{hint}"))
        })?;
        if !out.status.success() {
            return Err(bmsg(format!(
                "plugin {:?} failed (`{prog}`): {}",
                spec.id,
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
    }
    let src = if let Some(ref art) = spec.artifact_path {
        Some(art.clone())
    } else if spec.uses_default_cargo {
        let dir = spec
            .source_dir
            .join("target")
            .join(&spec.target)
            .join(if spec.release { "release" } else { "debug" });
        Some(
            std::fs::read_dir(&dir)
                .ok()
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path())
                .find(|p| p.extension().and_then(|e| e.to_str()) == Some("wasm"))
                .ok_or_else(|| {
                    bmsg(format!(
                        "no .wasm artifact for {:?} in {}",
                        spec.id,
                        dir.display()
                    ))
                })?,
        )
    } else {
        None
    };
    let bytes = match src {
        Some(p) => {
            let b = std::fs::read(&p).map_err(|e| bctx("read artifact", e))?;
            atomic_write_wasm(&spec.output_path, &b)?;
            b
        }
        None => {
            let b = std::fs::read(&spec.output_path).map_err(|e| bctx("read output", e))?;
            validate_wasm_component_header(Some(&spec.output_path), &b).map_err(bmsg)?;
            b
        }
    };
    let sk = match (&spec.sign_key_path, cli_key) {
        (Some(p), _) => {
            validate_secret_key_permissions(p).map_err(bmsg)?;
            Some(Arc::new(load_secret_key(p).map_err(bmsg)?))
        }
        (None, k) => k,
    };
    let signed = if let Some(key) = sk {
        atomic_write_wasm_signature(
            &spec.output_path,
            &WasmSignatureEnvelope::sign(&key, &bytes, Some(spec.id.clone())).map_err(bmsg)?,
        )?;
        true
    } else {
        false
    };
    Ok(PluginBuildSuccess {
        id: spec.id.clone(),
        output_path: spec.output_path.clone(),
        bytes: bytes.len(),
        duration_ms: start.elapsed().as_millis() as u64,
        signed,
    })
}

pub async fn build_all_plugins_with_signing(
    specs: &[ResolvedPluginBuild],
    jobs: Option<usize>,
    cli_key: Option<Arc<MlDsa65SecretKey>>,
) -> BuildSummary {
    let sem = Arc::new(Semaphore::new(
        jobs.unwrap_or_else(|| std::thread::available_parallelism().map_or(2, |n| n.get()))
            .max(1),
    ));
    let hs: Vec<_> = specs
        .iter()
        .cloned()
        .map(|spec| {
            let (sem, key) = (Arc::clone(&sem), cli_key.clone());
            tokio::spawn(async move {
                let _p = sem.acquire_owned().await.expect("semaphore");
                match build_single_plugin_with_signing(&spec, key).await {
                    Ok(ok) => PluginBuildOutcome::Success(ok),
                    Err(error) => PluginBuildOutcome::Failed { id: spec.id, error },
                }
            })
        })
        .collect();
    let mut outcomes = Vec::with_capacity(hs.len());
    for h in hs {
        outcomes.push(h.await.unwrap_or_else(|e| PluginBuildOutcome::Failed {
            id: "<task>".into(),
            error: bmsg(e),
        }));
    }
    BuildSummary { outcomes }
}

fn prepare_builds(
    path: &str,
    opts: &BuildRunOptions,
) -> Result<(Vec<ResolvedPluginBuild>, Option<Arc<MlDsa65SecretKey>>)> {
    let p = Path::new(path);
    let base = p
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let raw = std::fs::read_to_string(p).map_err(|e| bctx(path, e))?;
    let specs =
        resolve_plugin_builds(base, &extract_plugin_builds(&parse_yaml(&raw).value)?, opts)?;
    let key = opts
        .sign_key
        .as_deref()
        .map(|k| {
            let p = Path::new(k);
            validate_secret_key_permissions(p)?;
            load_secret_key(p).map(Arc::new)
        })
        .transpose()
        .map_err(bmsg)?;
    Ok((specs, key))
}

fn print_build_summary(sum: &BuildSummary) {
    for o in &sum.outcomes {
        match o {
            PluginBuildOutcome::Success(s) => println!(
                "Built {} -> {} ({} bytes, {}ms{})",
                s.id,
                s.output_path.display(),
                s.bytes,
                s.duration_ms,
                if s.signed { ", signed" } else { "" }
            ),
            PluginBuildOutcome::Failed { id, error } => eprintln!("Failed to build {id}: {error}"),
        }
    }
}

pub async fn run_build(opts: &BuildOptions, _env_map: &BTreeMap<String, String>) -> Result<i32> {
    let (specs, key) = prepare_builds(&opts.path, &opts.build)?;
    if specs.is_empty() {
        println!("No plugin builds configured in {}", opts.path);
        return Ok(0);
    }
    let sum = build_all_plugins_with_signing(&specs, opts.build.jobs, key).await;
    print_build_summary(&sum);
    Ok(i32::from(!sum.all_succeeded()))
}

#[cfg(feature = "hmr")]
struct HmrServerHandle {
    addr: std::net::SocketAddr,
    server: ntex::server::Server,
    system: ntex::rt::System,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(feature = "hmr")]
impl HmrServerHandle {
    async fn start(port: u16, ctrl: HmrHttpControl) -> Result<Self> {
        let bind_addr = loopback_bind_addr(port);
        let listener = std::net::TcpListener::bind(bind_addr)
            .map_err(|e| bctx(&format!("bind HMR server on {bind_addr}"), e))?;
        let addr = listener.local_addr().map_err(bmsg)?;
        let (tx, rx) = tokio::sync::oneshot::channel::<
            std::result::Result<(ntex::server::Server, ntex::rt::System), String>,
        >();
        let thread = std::thread::Builder::new()
            .name("cordis-dev-hmr".into())
            .spawn(move || {
                ntex::rt::System::new("cordis-dev-hmr", ntex::rt::DefaultRuntime).block_on(
                    async move {
                        let srv = ntex::web::HttpServer::new(async move |_| {
                            let c = ctrl.clone();
                            ntex::web::App::new().configure(move |cfg| c.configure_ntex(cfg))
                        })
                        .workers(1)
                        .disable_signals()
                        .listen(listener, ntex::SharedCfg::new("cordis-dev-hmr"));
                        match srv {
                            Ok(bound) => {
                                let handle = bound.run();
                                let _ = tx.send(Ok((handle.clone(), ntex::rt::System::current())));
                                let _ = handle.await;
                            }
                            Err(e) => {
                                let _ = tx.send(Err(e.to_string()));
                            }
                        }
                    },
                );
            })
            .map_err(|e| bctx("spawn HMR server thread", e))?;
        let (server, system) = rx
            .await
            .map_err(|_| bmsg("HMR server thread terminated before ready"))?
            .map_err(bmsg)?;
        Ok(Self {
            addr,
            server,
            system,
            thread: Some(thread),
        })
    }

    async fn shutdown(mut self) {
        self.server.stop(true).await;
        self.system.stop();
        if let Some(t) = self.thread.take() {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = t.join();
            })
            .await;
        }
    }
}

pub async fn run_dev(opts: DevOptions, env_map: &BTreeMap<String, String>) -> Result<i32> {
    run_dev_with_shutdown(opts, env_map, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
}

pub async fn run_dev_with_shutdown(
    opts: DevOptions,
    env_map: &BTreeMap<String, String>,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<i32> {
    let (specs, key) = prepare_builds(&opts.config.path, &opts.build)?;
    if !specs.is_empty() {
        let sum = build_all_plugins_with_signing(&specs, opts.build.jobs, key.clone()).await;
        print_build_summary(&sum);
        if !sum.all_succeeded() {
            return Ok(1);
        }
    }
    let svc = build_logger(&opts.config).map_err(bmsg)?;
    let rt = NativeRuntime::boot_with_env(&opts.config, &svc.logger("cordis"), Some(env_map))
        .await
        .map_err(bmsg)?;

    let win = Duration::from_millis(opts.debounce_ms.max(10));
    let max_wait = win.saturating_mul(4);

    #[cfg(feature = "hmr")]
    let hmr = {
        let hmr = WasmHmr::new(
            rt.ctx().clone(),
            rt.wasm_loader().clone(),
            HmrConfig {
                debounce: win,
                max_wait,
                ..Default::default()
            },
        );
        for p in rt.include().wasm_plugins().all() {
            let _ = hmr.register(
                &p.path,
                p.component,
                (*p.manifest).clone(),
                Some(p.observer),
            );
        }
        hmr
    };

    #[cfg(feature = "hmr")]
    let hmr_server = if !opts.no_hmr {
        let ctrl = HmrHttpControl::new(hmr.clone());
        let srv = HmrServerHandle::start(opts.hmr_port, ctrl).await?;
        println!("HMR server listening on http://{}", srv.addr);
        Some(srv)
    } else {
        None
    };

    let fs = Fs::new();
    let _fs_mount = fs.mount("file:", Arc::new(LocalFs::new())).map_err(bmsg)?;
    let cap = specs.len().saturating_mul(4).clamp(64, 1024);
    let (tx, mut rx) = mpsc::channel::<usize>(cap);
    let overflow = Arc::new(AtomicBool::new(false));
    let fs_debounce_ms = (opts.debounce_ms / 4).clamp(10, 40);
    let mut ws = Vec::new();
    for (idx, sp) in specs.iter().enumerate() {
        if let Ok(canon) = std::fs::canonicalize(&sp.source_dir)
            && let Ok(url) = Url::from_directory_path(&canon)
        {
            let filter = try_source_watch_filter(
                sp.toolchain,
                sp.watch_extensions.clone(),
                sp.ignore_dirs.iter().cloned().collect(),
                &sp.watch_ignore,
            )?;
            if let Ok(w) = fs.watch(
                url,
                WatchOptions {
                    debounce_ms: Some(fs_debounce_ms),
                    filter: Some(filter),
                },
            ) {
                let tx_i = tx.clone();
                let ov_i = Arc::clone(&overflow);
                ws.push((
                    w.clone(),
                    w.on_change(move |_| {
                        if let Err(mpsc::error::TrySendError::Full(_)) = tx_i.try_send(idx) {
                            ov_i.store(true, Ordering::Release);
                        }
                    }),
                ));
            }
        }
    }
    drop(tx);
    let (sc, kc, jobs) = (specs, key, opts.build.jobs);
    #[cfg(feature = "hmr")]
    let (hmr_bg, include_bg) = (hmr.clone(), rt.include().clone());
    let task = tokio::spawn(async move {
        let mut deb = WatchDebouncer::with_limits(win, max_wait, sc.len().max(1));
        loop {
            tokio::select! {
                biased;
                _ = async {
                    if let Some(dl) = deb.deadline() {
                        tokio::time::sleep_until(dl.into()).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    let now = Instant::now();
                    if overflow.swap(false, Ordering::AcqRel) {
                        deb.mark_overflow(now);
                    }
                    if let Some(batch) = deb.drain_ready(now) {
                        let dirty: Vec<_> = if batch.overflowed || overflow.swap(false, Ordering::AcqRel) {
                            sc.clone()
                        } else {
                            batch.items.into_iter().filter_map(|i| sc.get(i).cloned()).collect()
                        };
                        if !dirty.is_empty() {
                            let sum = build_all_plugins_with_signing(&dirty, jobs, kc.clone()).await;
                            print_build_summary(&sum);
                            #[cfg(feature = "hmr")]
                            {
                                let rebuilt: Vec<String> = sum
                                    .outcomes
                                    .iter()
                                    .filter_map(|o| match o {
                                        PluginBuildOutcome::Success(s) => {
                                            Some(s.output_path.to_string_lossy().into_owned())
                                        }
                                        PluginBuildOutcome::Failed { .. } => None,
                                    })
                                    .collect();
                                if !rebuilt.is_empty() {
                                    for p in include_bg.wasm_plugins().all() {
                                        if hmr_bg.get_component(&p.path).is_none() {
                                            let _ = hmr_bg.register(
                                                &p.path,
                                                p.component,
                                                (*p.manifest).clone(),
                                                Some(p.observer),
                                            );
                                        }
                                    }
                                    let _ = hmr_bg.reload_paths(&rebuilt).await;
                                }
                            }
                        }
                    }
                }
                maybe_idx = rx.recv() => {
                    match maybe_idx {
                        Some(idx) => {
                            let now = Instant::now();
                            deb.push(idx, now);
                            if overflow.swap(false, Ordering::AcqRel) {
                                deb.mark_overflow(now);
                            }
                        }
                        None => break,
                    }
                }
            }
        }
    });

    shutdown.await;
    task.abort();
    for (w, unsub) in ws {
        unsub();
        w.dispose();
    }
    #[cfg(feature = "hmr")]
    {
        if let Some(srv) = hmr_server {
            srv.shutdown().await;
        }
        hmr.dispose();
    }
    rt.shutdown(Some(SignalKind::SigInt)).await;
    Ok(0)
}
