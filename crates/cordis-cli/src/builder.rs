//! Polyglot WASM plugin builder, source-watch filtering (`GlobMatcher` + `load_workspace_manifests`),
//! atomic artifact staging, and `cordis dev` loop sharing `WatchDebouncer`.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::include::resolve_config_sync;
use cordis_fs::{EntryType, Fs, GlobMatcher, LocalFs, WalkOptions, WatchFilter, WatchOptions};
use cordis_integrity::{MlDsa65Keypair, MlDsa65SecretKey};
use cordis_package_wasm::{WasmSignatureEnvelope, validate_wasm_component_header};
use futures_util::StreamExt;
use tokio::process::Command;
use tokio::sync::{Semaphore, mpsc};
use url::Url;

use crate::cli::{BuildOptions, DevOptions};
pub use crate::config::{BuildRunOptions, DEFAULT_IGNORED_WATCH_DIRS};
use crate::config::{DEFAULT_WIT_WORLD, PluginBuildConfig, PluginPolicyError, PluginToolchain, SignalKind, extract_plugin_builds, validate_secret_key_permissions, validate_wit_world};
use crate::env::loader::{CliEnvResult, load_cli_env_for_config_with_process_env};
use crate::env::{ConfineError, canonicalize_under_canon_root, has_traversal_or_abs};
#[cfg(feature = "hmr")]
use crate::hmr::{HmrConfig, HmrHttpControl, ReloadError, ReloadErrorPhase, ReloadEvent, WasmHmr, loopback_bind_addr};
use crate::integrity::load_secret_key;
use crate::io::write_file_atomic;
use crate::worker::debouncer::run_debounced_channel_loop;
use crate::worker::{NativeRuntime, WatchDebouncer, build_logger};

type Result<T> = std::result::Result<T, BuildError>;

const MAX_PLUGIN_MANIFESTS: usize = 128;

const PRESET_BUILD_HOST_ENV_ALLOWLIST: &[&str] =
  &["PATH", "HOME", "USER", "TMPDIR", "TEMP", "TMP", "WASI_SDK_PATH", "LANG", "LC_ALL", "TERM", "SYSTEMROOT", "WINDIR", "RUSTUP_HOME", "SSL_CERT_FILE", "SSL_CERT_DIR"];

fn apply_preset_build_env(cmd: &mut Command, prog: &str) {
  cmd.env_clear();
  for key in PRESET_BUILD_HOST_ENV_ALLOWLIST {
    if let Some(val) = std::env::var_os(key) {
      cmd.env(key, val);
    }
  }
  if matches!(prog, "clang" | "clang++")
    && let Some(sdk) = std::env::var_os("WASI_SDK_PATH").filter(|s| !s.is_empty())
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
    self.outcomes.iter().all(|o| matches!(o, PluginBuildOutcome::Success(_)))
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
  let by_file: &[(&[&str], PluginToolchain)] = &[(&["Cargo.toml"], Rust), (&["go.mod"], Go), (&["pyproject.toml", "app.py", "plugin.py", "main.py"], Python), (&["tsconfig.json"], TypeScript)];
  for &(fs, tc) in by_file {
    if fs.iter().any(|f| has(f)) {
      return Some(tc);
    }
  }
  let mut exts: Vec<String> = std::fs::read_dir(dir).ok()?.flatten().filter_map(|e| e.path().extension()?.to_str().map(str::to_ascii_lowercase)).collect();
  if let Ok(src_rd) = std::fs::read_dir(dir.join("src")) {
    exts.extend(src_rd.flatten().filter_map(|e| e.path().extension()?.to_str().map(str::to_ascii_lowercase)));
  }
  let ext = |l: &[&str]| exts.iter().any(|e| l.contains(&e.as_str()));
  if has("package.json") {
    return Some(if ext(&["ts", "mts", "cts"]) { TypeScript } else { JavaScript });
  }
  if has("CMakeLists.txt") {
    return Some(if ext(&["cpp", "cc", "cxx", "hpp"]) { Cpp } else { C });
  }
  let by_ext: &[(PluginToolchain, &[&str])] = &[(Cpp, &["cpp", "cc", "cxx"]), (C, &["c"]), (Python, &["py"]), (Go, &["go"]), (TypeScript, &["ts", "mts", "cts"]), (JavaScript, &["js", "mjs", "cjs"])];
  by_ext.iter().find(|(_, l)| ext(l)).map(|(tc, _)| *tc)
}

pub fn resolve_plugin_toolchain(cfg: Option<PluginToolchain>, dir: &Path) -> Result<PluginToolchain> {
  match cfg {
    Some(PluginToolchain::Auto) | None => detect_plugin_toolchain(dir).ok_or_else(|| {
      bmsg(format!(
        "unable to auto-detect plugin toolchain in `{}`; specify a built-in `toolchain` (rust, c, cpp, go, python, javascript, typescript) or configure an explicit `build: [...]` command in cordis.yml",
        dir.display()
      ))
    }),
    Some(tc) => Ok(tc),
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

pub fn preset_build_steps(tc: PluginToolchain, dir: &Path, target: &str, world: &str, release: bool, output: &Path) -> Vec<Vec<String>> {
  let out = output.to_string_lossy().into_owned();
  let wit = ["wit", "wit/world.wit", "../wit"].into_iter().find(|c| dir.join(c).exists()).unwrap_or("wit");
  let with_out = |mut v: Vec<String>| {
    v.push(out.clone());
    v
  };
  match tc {
    PluginToolchain::Auto | PluginToolchain::Rust => {
      vec![argv(&format!("cargo build --target {target}{}", if release { " --release" } else { "" }))]
    }
    PluginToolchain::C => {
      let entry = probe_entry(dir, &["c"], "src/plugin.c");
      let world_stem = world.replace('-', "_");
      let mut step = vec!["clang".into(), "--target=wasm32-wasip2".into()];
      if let Ok(sdk) = std::env::var("WASI_SDK_PATH")
        && !sdk.is_empty()
      {
        let sysroot = PathBuf::from(sdk).join("share/wasi-sysroot");
        if sysroot.is_dir() {
          step.push(format!("--sysroot={}", sysroot.display()));
        }
      }
      step.push(if release { "-O2" } else { "-O0" }.into());
      step.extend(argv("-mexec-model=reactor -Igen"));
      step.push(entry);
      step.extend(argv(&format!("gen/{world_stem}.c gen/{world_stem}_component_type.o -o")));
      vec![argv(&format!("wit-bindgen c --world {world} --out-dir gen {wit}")), with_out(step)]
    }
    PluginToolchain::Cpp => {
      let entry = probe_entry(dir, &["cpp", "cc", "cxx"], "src/plugin.cpp");
      let world_stem = world.replace('-', "_");
      let opt = if release { "-O2" } else { "-O0" };
      let sysroot =
        std::env::var("WASI_SDK_PATH").ok().filter(|s| !s.is_empty()).map(|sdk| PathBuf::from(sdk).join("share/wasi-sysroot")).filter(|p| p.is_dir()).map(|p| format!("--sysroot={}", p.display()));

      let mut cc_step = vec!["clang".into(), "--target=wasm32-wasip2".into()];
      if let Some(ref sr) = sysroot {
        cc_step.push(sr.clone());
      }
      cc_step.push(opt.into());
      cc_step.extend(argv(&format!("-Igen -c gen/{world_stem}.c -o gen/{world_stem}.o")));

      let mut cxx_step = vec!["clang++".into(), "--target=wasm32-wasip2".into()];
      if let Some(sr) = sysroot {
        cxx_step.push(sr);
      }
      cxx_step.push("-std=c++20".into());
      cxx_step.push(opt.into());
      cxx_step.extend(argv("-mexec-model=reactor -Igen"));
      cxx_step.push(entry);
      cxx_step.extend(argv(&format!("gen/{world_stem}.o gen/{world_stem}_component_type.o -o")));

      vec![argv(&format!("wit-bindgen c --world {world} --out-dir gen {wit}")), cc_step, with_out(cxx_step)]
    }
    PluginToolchain::Go => {
      let mut c = with_out(argv(&format!("tinygo build -target=wasip2 --wit-package {wit} --wit-world {world} -o")));
      c.push(".".into());
      vec![argv(&format!("wit-bindgen-go generate --world {world} --out internal/gen {wit}")), c]
    }
    PluginToolchain::Python => {
      let e = probe_entry(dir, &["py"], "app.py");
      let m = Path::new(&e).file_stem().and_then(|s| s.to_str()).unwrap_or("app");
      vec![with_out(argv(&format!("componentize-py -d {wit} -w {world} componentize {m} -o")))]
    }
    PluginToolchain::JavaScript => {
      let e = probe_entry(dir, &["js", "mjs"], "src/plugin.js");
      vec![with_out(argv(&format!("jco componentize {e} --wit {wit} --world-name {world} -o")))]
    }
    PluginToolchain::TypeScript => {
      let e = probe_entry(dir, &["ts", "mts"], "src/plugin.ts");
      let stem = Path::new(&e).file_stem().and_then(|s| s.to_str()).unwrap_or("plugin");
      vec![vec!["tsc".into()], with_out(argv(&format!("jco componentize dist/{stem}.js --wit {wit} --world-name {world} -o")))]
    }
  }
}

pub(crate) fn preset_required_binaries(tc: PluginToolchain, dir: &Path) -> Vec<String> {
  let mut bins = Vec::new();
  for step in preset_build_steps(tc, dir, "wasm32-wasip2", DEFAULT_WIT_WORLD, false, Path::new("out.wasm")) {
    if let Some(prog) = step.first()
      && !bins.iter().any(|b| b == prog)
    {
      bins.push(prog.clone());
    }
  }
  bins
}

pub fn matches_source_watch_path_with_filters(rel_path: &str, tc: PluginToolchain, extra_ext: &[String], extra_ignore: &HashSet<String>, ignore_matcher: Option<&GlobMatcher>) -> bool {
  let norm = rel_path.replace('\\', "/");
  let t = norm.trim_start_matches("./").trim_start_matches('/');
  if t.is_empty() || t.split('/').any(|s| DEFAULT_IGNORED_WATCH_DIRS.contains(&s) || extra_ignore.contains(s)) || ignore_matcher.is_some_and(|m| m.is_match(t)) {
    return false;
  }
  let (names, exts): (&[&str], &[&str]) = match tc {
    PluginToolchain::Auto | PluginToolchain::Rust => (&["Cargo.toml", "Cargo.lock"], &["rs", "toml", "wit"]),
    PluginToolchain::C => (&["CMakeLists.txt", "Makefile"], &["c", "h", "wit"]),
    PluginToolchain::Cpp => (&["CMakeLists.txt", "Makefile"], &["cpp", "cc", "cxx", "hpp", "h", "wit"]),
    PluginToolchain::Go => (&["go.mod", "go.sum"], &["go", "mod", "sum", "wit"]),
    PluginToolchain::Python => (&["pyproject.toml"], &["py", "toml", "wit"]),
    PluginToolchain::JavaScript => (&["package.json"], &["js", "mjs", "cjs", "wit"]),
    PluginToolchain::TypeScript => (&["package.json", "tsconfig.json"], &["ts", "mts", "cts", "wit"]),
  };
  let p = Path::new(t);
  if p.file_name().and_then(|n| n.to_str()).is_some_and(|n| names.contains(&n)) {
    return true;
  }
  p.extension()
    .and_then(|e| e.to_str())
    .map(str::to_ascii_lowercase)
    .is_some_and(|ext| exts.contains(&ext.as_str()) || extra_ext.iter().any(|e| e.trim().trim_start_matches('.').eq_ignore_ascii_case(&ext)))
}

pub fn try_source_watch_filter(tc: PluginToolchain, extra_ext: Vec<String>, extra_ignore: HashSet<String>, watch_ignore: &[String]) -> Result<WatchFilter> {
  let m = (!watch_ignore.is_empty()).then(|| GlobMatcher::try_new(watch_ignore).map_err(|e| bctx("invalid watch_ignore glob", e))).transpose()?;
  Ok(WatchFilter::Predicate(Arc::new(move |rel: &str, _| matches_source_watch_path_with_filters(rel, tc, &extra_ext, &extra_ignore, m.as_ref()))))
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
  let cargo_dir = match cordis_fs::open_dir_nofollow(&dir.join(".cargo")) {
    Ok(d) => d,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
    Err(e) if e.kind() == std::io::ErrorKind::NotADirectory => {
      if cordis_fs::open_dir_nofollow(dir).and_then(|d| d.symlink_metadata(".cargo")).is_ok_and(|m| !m.file_type().is_symlink()) {
        return Ok(());
      }
      return Err(pol(format!("forbidden symlinked `.cargo` in {lbl}")));
    }
    Err(_) => return Err(pol(format!("forbidden symlinked `.cargo` in {lbl}"))),
  };
  for (name, rel) in [("config.toml", ".cargo/config.toml"), ("config", ".cargo/config")] {
    if cargo_dir.symlink_metadata(name).is_ok() {
      return Err(pol(format!("forbidden Cargo config `{rel}` in {lbl}")));
    }
  }
  Ok(())
}

fn block_on_walk<T: Send>(fut: impl std::future::Future<Output = T> + Send) -> T {
  let run = || tokio::runtime::Builder::new_current_thread().enable_all().build().expect("tokio runtime").block_on(fut);
  if tokio::runtime::Handle::try_current().is_ok() { std::thread::scope(|s| s.spawn(run).join().expect("walk thread")) } else { run() }
}

fn load_workspace_manifests(root: &Path, parsed: &toml::Value, members: &[String], pol: &impl Fn(String) -> BuildError) -> Result<Vec<PathBuf>> {
  GlobMatcher::try_new(members).map_err(|e| pol(format!("invalid workspace glob: {e}")))?;
  let excludes: Vec<String> = tget(parsed, "workspace", "exclude").and_then(toml::Value::as_array).into_iter().flatten().filter_map(toml::Value::as_str).map(ToString::to_string).collect();
  let ex_m = (!excludes.is_empty()).then(|| GlobMatcher::try_new(&excludes)).transpose().map_err(|e| pol(format!("invalid workspace exclude glob: {e}")))?;
  let excluded = |rel: &str| ex_m.as_ref().is_some_and(|ex| ex.is_match(rel) || rel.match_indices('/').any(|(i, _)| ex.is_match(&rel[..i])));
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
    let fs = Fs::new();
    let root_url = Url::from_directory_path(root).map_err(|()| pol(format!("cannot convert `{}` to file URL", root.display())))?;
    let _mount = fs.mount(root_url.as_str(), Arc::new(LocalFs::new())).map_err(|e| pol(format!("workspace fs mount failed: {e}")))?;
    let mut exclude_pats: Vec<String> = DEFAULT_IGNORED_WATCH_DIRS.iter().flat_map(|d| [(*d).to_owned(), format!("**/{d}")]).collect();
    exclude_pats.extend(excludes.iter().cloned());
    let opts = WalkOptions { include_dirs: true, follow_symlinks: false, exclude: exclude_pats, ..WalkOptions::default() };
    let entries = block_on_walk(async {
      let mut stream = fs.glob(root_url, members, opts);
      let mut found = Vec::new();
      while let Some(item) = stream.next().await {
        if let Ok(entry) = item {
          found.push(entry);
        }
      }
      found
    });
    let mut seen = HashSet::new();
    for entry in entries {
      let Ok(dir) = entry.url.to_file_path() else {
        continue;
      };
      if !matches!(entry.entry_type, EntryType::Directory | EntryType::Symlink) || !dir.is_dir() {
        continue;
      }
      let canon = canonicalize_under_canon_root(root, &dir, true).map_err(|e| match e {
        ConfineError::Escapes => pol(format!("workspace member `{}` escapes plugin root", dir.display())),
        ConfineError::BaseIo(err) | ConfineError::TargetIo(err) => pol(format!("workspace dir `{}` unreadable: {err}", dir.display())),
      })?;
      if seen.insert(canon) && dir.join("Cargo.toml").is_file() {
        dirs.push(dir);
      }
    }
  }
  Ok(dirs)
}

/// Fail-closed pre-build gate for Rust plugin sources, reusing `GlobMatcher` and
/// `load_workspace_manifests` while enforcing symlink and path-traversal containment.
pub fn validate_rust_plugin_source(dir: &Path, id: &str) -> Result<()> {
  let pol = |reason: String| BuildError::Policy(PluginPolicyError { path: format!("{id} ({})", dir.display()), reason });
  let root = std::fs::canonicalize(dir).map_err(|e| pol(format!("cannot canonicalize source dir: {e}")))?;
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
    canonicalize_under_canon_root(&root, t, true).map_err(|e| match e {
      ConfineError::Escapes => pol(format!("{lbl} escapes plugin root")),
      ConfineError::BaseIo(err) | ConfineError::TargetIo(err) => pol(format!("{lbl} unreadable: {err}")),
    })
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
    let cap_cdir = cordis_fs::open_dir_nofollow(&cdir).map_err(|e| pol(format!("{lbl} unreadable: {e}")))?;
    if cap_cdir.symlink_metadata("build.rs").is_ok() {
      return Err(pol(format!("build.rs is forbidden in {lbl}")));
    }
    let mpath = inside(&cdir.join("Cargo.toml"), &format!("{lbl} Cargo.toml"))?;
    let parsed: toml::Value =
      toml::from_str(&crate::io::read_bounded_string_nofollow(&mpath, crate::io::MAX_CONFIG_FILE_BYTES).map_err(|e| pol(e.to_string()))?).map_err(|e| pol(format!("invalid {lbl} Cargo.toml: {e}")))?;
    if tget(&parsed, "package", "build").is_some_and(|b| b.as_bool() != Some(false)) {
      return Err(pol(format!("custom package.build is forbidden in {lbl}")));
    }
    if tget(&parsed, "lib", "proc-macro").and_then(toml::Value::as_bool) == Some(true) || tget(&parsed, "lib", "proc_macro").and_then(toml::Value::as_bool) == Some(true) {
      return Err(pol(format!("proc-macro crates are forbidden in {lbl}")));
    }
    if let Some(members) = tget(&parsed, "workspace", "members").and_then(toml::Value::as_array) {
      let pats: Vec<String> = members
        .iter()
        .map(|v| {
          let raw = v.as_str().ok_or_else(|| pol("workspace member must be a string".into()))?;
          if has_traversal_or_abs(Path::new(raw)) { Err(pol(format!("workspace member `{raw}` escapes plugin root"))) } else { Ok(raw.to_string()) }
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
  matches!(program, "cargo" | "tinygo" | "wit-bindgen-go" | "componentize-py" | "wit-bindgen" | "clang" | "clang++" | "jco" | "tsc")
}

pub fn validate_polyglot_plugin_source(spec: &ResolvedPluginBuild, steps: &[Vec<String>]) -> Result<()> {
  let pol = |r: String| BuildError::Policy(PluginPolicyError { path: format!("{} ({})", spec.id, spec.source_dir.display()), reason: r });
  for step in steps {
    let Some(prog) = step.first() else {
      return Err(pol("preset build step cannot be empty".into()));
    };
    if prog.contains('/') || prog.contains('\\') || !is_allowed_preset_compiler(prog) {
      return Err(pol(format!("preset build command {prog:?} is not an allowed bare host compiler binary; set an explicit `build: [...]` in cordis.yml for custom tools")));
    }
  }
  let root = std::fs::canonicalize(&spec.source_dir).map_err(|e| pol(format!("cannot canonicalize plugin source dir: {e}")))?;
  if !root.is_dir() {
    return Err(pol("plugin source path is not a directory".into()));
  }
  for rel in ["wit", "wit/world.wit", "cordis-plugin.wit", "wit/cordis-plugin.wit"] {
    let cand = spec.source_dir.join(rel);
    if std::fs::symlink_metadata(&cand).is_ok() {
      canonicalize_under_canon_root(&root, &cand, true).map_err(|e| match e {
        ConfineError::Escapes => pol(format!("WIT path `{rel}` escapes plugin source directory")),
        ConfineError::BaseIo(err) | ConfineError::TargetIo(err) => pol(format!("WIT path `{rel}` unreadable: {err}")),
      })?;
    }
  }
  Ok(())
}

pub fn atomic_write_wasm(dest: &Path, bytes: &[u8]) -> Result<()> {
  validate_wasm_component_header(Some(dest), bytes).map_err(|e| bctx("invalid WASM component", e))?;
  write_file_atomic(dest, bytes, "wasm artifact").map_err(bmsg)
}
pub fn atomic_write_wasm_signature(dest: &Path, env: &WasmSignatureEnvelope) -> Result<PathBuf> {
  let sp = WasmSignatureEnvelope::sidecar_path_for(dest);
  write_file_atomic(&sp, &env.to_postcard().map_err(bmsg)?, "wasm signature").map_err(bmsg)?;
  Ok(sp)
}

pub fn resolve_plugin_builds(base: &Path, cfgs: &[PluginBuildConfig], opts: &BuildRunOptions) -> Result<Vec<ResolvedPluginBuild>> {
  let join = |p: &str| {
    let pb = PathBuf::from(p);
    if pb.is_absolute() { pb } else { base.join(pb) }
  };
  cfgs
    .iter()
    .enumerate()
    .map(|(i, c)| {
      c.validate()?;
      let (source_dir, output_path) = (join(&c.source), join(&c.output));
      let world = validate_wit_world(c.world.as_deref().or(opts.world.as_deref()).unwrap_or(DEFAULT_WIT_WORLD)).map_err(bmsg)?.to_string();
      let (tc, steps, def_cargo, preset) = if c.build.is_empty() {
        let tc = resolve_plugin_toolchain(c.toolchain, &source_dir)?;
        let st = preset_build_steps(tc, &source_dir, &opts.target, &world, opts.release, &output_path);
        (tc, st, matches!(tc, PluginToolchain::Auto | PluginToolchain::Rust), true)
      } else {
        let tc = match c.toolchain {
          Some(PluginToolchain::Auto) | None => detect_plugin_toolchain(&source_dir).unwrap_or(PluginToolchain::Auto),
          Some(tc) => tc,
        };
        (tc, vec![c.build.clone()], false, false)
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

pub async fn build_single_plugin_with_signing(spec: &ResolvedPluginBuild, cli_key: Option<Arc<MlDsa65SecretKey>>) -> Result<PluginBuildSuccess> {
  build_single_plugin_with_signing_and_env(spec, cli_key, None).await
}

pub async fn build_single_plugin_with_signing_and_env(spec: &ResolvedPluginBuild, cli_key: Option<Arc<MlDsa65SecretKey>>, env_map: Option<&BTreeMap<String, String>>) -> Result<PluginBuildSuccess> {
  let start = Instant::now();
  if spec.uses_preset_build {
    validate_polyglot_plugin_source(spec, spec.command_steps())?;
  }
  if spec.uses_default_cargo {
    validate_rust_plugin_source(&spec.source_dir, &spec.id)?;
  }
  if let Some(dir) = spec.output_path.parent().filter(|p| !p.as_os_str().is_empty()) {
    std::fs::create_dir_all(dir).map_err(|e| bctx("create output dir", e))?;
  }
  for step in spec.command_steps() {
    let Some((prog, args)) = step.split_first() else {
      continue;
    };
    let mut cmd = Command::new(prog);
    cmd.args(args).current_dir(&spec.source_dir);
    if spec.uses_preset_build {
      apply_preset_build_env(&mut cmd, prog);
    } else if let Some(env) = env_map {
      for (k, v) in env {
        cmd.env(k, v);
      }
    }
    let out = cmd.output().await.map_err(|e| bmsg(format!("spawn `{prog}`: {e}")))?;
    if !out.status.success() {
      return Err(bmsg(format!("plugin {:?} failed (`{prog}`): {}", spec.id, String::from_utf8_lossy(&out.stderr).trim())));
    }
  }
  let src = if let Some(ref art) = spec.artifact_path {
    Some(art.clone())
  } else if spec.uses_default_cargo {
    let dir = spec.source_dir.join("target").join(&spec.target).join(if spec.release { "release" } else { "debug" });
    Some(
      std::fs::read_dir(&dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("wasm"))
        .ok_or_else(|| bmsg(format!("no .wasm artifact for {:?} in {}", spec.id, dir.display())))?,
    )
  } else {
    None
  };
  let bytes = match src {
    Some(p) => {
      let b = crate::io::read_bounded_bytes(&p, crate::io::MAX_WASM_FILE_BYTES).map_err(|e| bctx("read artifact", e))?;
      atomic_write_wasm(&spec.output_path, &b)?;
      b
    }
    None => {
      let b = crate::io::read_bounded_bytes(&spec.output_path, crate::io::MAX_WASM_FILE_BYTES).map_err(|e| bctx("read output", e))?;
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
    atomic_write_wasm_signature(&spec.output_path, &WasmSignatureEnvelope::sign(&key, &bytes, Some(spec.id.clone())).map_err(bmsg)?)?;
    true
  } else {
    false
  };
  Ok(PluginBuildSuccess { id: spec.id.clone(), output_path: spec.output_path.clone(), bytes: bytes.len(), duration_ms: start.elapsed().as_millis() as u64, signed })
}

pub async fn build_all_plugins_with_signing_and_env(
  specs: &[ResolvedPluginBuild], jobs: Option<usize>, cli_key: Option<Arc<MlDsa65SecretKey>>, env_map: Option<&BTreeMap<String, String>>,
) -> BuildSummary {
  let sem = Arc::new(Semaphore::new(jobs.unwrap_or_else(|| std::thread::available_parallelism().map_or(2, |n| n.get())).max(1)));
  let shared_env = env_map.map(|m| Arc::new(m.clone()));
  let hs: Vec<_> = specs
    .iter()
    .cloned()
    .map(|spec| {
      let (sem, key, env) = (Arc::clone(&sem), cli_key.clone(), shared_env.clone());
      tokio::spawn(async move {
        let _p = sem.acquire_owned().await.expect("semaphore");
        let step_env = if spec.uses_preset_build { None } else { env.as_deref() };
        match build_single_plugin_with_signing_and_env(&spec, key, step_env).await {
          Ok(ok) => PluginBuildOutcome::Success(ok),
          Err(error) => PluginBuildOutcome::Failed { id: spec.id, error },
        }
      })
    })
    .collect();
  let mut outcomes = Vec::with_capacity(hs.len());
  for h in hs {
    outcomes.push(h.await.unwrap_or_else(|e| PluginBuildOutcome::Failed { id: "<task>".into(), error: bmsg(e) }));
  }
  BuildSummary { outcomes }
}

fn prepare_builds(
  path: &str, opts: &BuildRunOptions, env: &CliEnvResult, env_prefix: Option<&str>, config_overrides: &[(String, String)],
) -> Result<(Vec<ResolvedPluginBuild>, Option<Arc<MlDsa65SecretKey>>)> {
  let p = Path::new(path);
  let base = p.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
  let resolved = resolve_config_sync(p, env, env_prefix, config_overrides).map_err(bmsg)?;
  let specs = resolve_plugin_builds(base, &extract_plugin_builds(&resolved.value)?, opts)?;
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

#[cfg(feature = "hmr")]
pub fn format_hmr_reload_event(event: &ReloadEvent) -> Option<(bool, String)> {
  match event {
    ReloadEvent::Reloaded { path, plugin_name, replaced_fibers } => Some((false, format!("HMR reloaded {plugin_name} ({path}, {replaced_fibers} fiber(s))"))),
    ReloadEvent::Failed { path, error } => Some((true, format!("HMR reload failed [{:?}:{}] ({path}): {}", error.phase, error.plugin_name, error.message))),
    _ => None,
  }
}

#[cfg(feature = "hmr")]
fn log_hmr_reload_events(events: &[ReloadEvent]) {
  for ev in events {
    if let Some((is_err, line)) = format_hmr_reload_event(ev) {
      if is_err {
        eprintln!("{line}");
      } else {
        println!("{line}");
      }
    }
  }
}

fn print_build_summary(sum: &BuildSummary) {
  for o in &sum.outcomes {
    match o {
      PluginBuildOutcome::Success(s) => println!("Built {} -> {} ({} bytes, {}ms{})", s.id, s.output_path.display(), s.bytes, s.duration_ms, if s.signed { ", signed" } else { "" }),
      PluginBuildOutcome::Failed { id, error } => eprintln!("Failed to build {id}: {error}"),
    }
  }
}

pub fn format_build_summary_json(sum: &BuildSummary) -> Result<String> {
  let outcomes: Vec<serde_json::Value> = sum
    .outcomes
    .iter()
    .map(|o| match o {
      PluginBuildOutcome::Success(s) => serde_json::json!({
        "id": s.id,
        "status": "success",
        "output_path": s.output_path.to_string_lossy(),
        "bytes": s.bytes,
        "duration_ms": s.duration_ms,
        "signed": s.signed,
      }),
      PluginBuildOutcome::Failed { id, error } => serde_json::json!({
        "id": id,
        "status": "failed",
        "error": error.to_string(),
      }),
    })
    .collect();
  serde_json::to_string_pretty(&serde_json::json!({ "ok": sum.all_succeeded(), "outcomes": outcomes })).map_err(bmsg)
}

pub async fn run_build(opts: &BuildOptions, env_map: &BTreeMap<String, String>) -> Result<i32> {
  let env = load_cli_env_for_config_with_process_env(&opts.path, &opts.env, env_map).map_err(|e| bctx("failed to load .env files", e))?;
  run_build_with_cli_env(opts, &env, opts.env.env_prefix.as_deref(), &[]).await
}

pub async fn run_build_with_cli_env(opts: &BuildOptions, env: &CliEnvResult, env_prefix: Option<&str>, config_overrides: &[(String, String)]) -> Result<i32> {
  let (mut specs, key) = prepare_builds(&opts.path, &opts.build, env, env_prefix, config_overrides)?;
  if !opts.plugins.is_empty() {
    let available: HashSet<&str> = specs.iter().map(|s| s.id.as_str()).collect();
    let mut selected: HashSet<&str> = HashSet::with_capacity(opts.plugins.len());
    for raw in &opts.plugins {
      let id = raw.trim();
      if id.is_empty() {
        return Err(bmsg("`--plugin` filter cannot be empty"));
      }
      if !available.contains(id) {
        let mut known: Vec<&str> = available.iter().copied().collect();
        known.sort_unstable();
        return Err(bmsg(format!("unknown plugin `{id}` in `{}` (configured: {})", opts.path, if known.is_empty() { "<none>".to_owned() } else { known.join(", ") })));
      }
      selected.insert(id);
    }
    specs.retain(|s| selected.contains(s.id.as_str()));
  }
  if specs.is_empty() {
    if opts.json {
      println!("{}", format_build_summary_json(&BuildSummary::default())?);
    } else {
      println!("No plugin builds configured in {}", opts.path);
    }
    return Ok(0);
  }
  let sum = build_all_plugins_with_signing_and_env(&specs, opts.build.jobs, key, Some(env.loaded.env.as_map())).await;
  if opts.json {
    println!("{}", format_build_summary_json(&sum)?);
  } else {
    print_build_summary(&sum);
  }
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
    let listener = std::net::TcpListener::bind(bind_addr).map_err(|e| bctx(&format!("bind HMR server on {bind_addr}"), e))?;
    let addr = listener.local_addr().map_err(bmsg)?;
    let (tx, rx) = tokio::sync::oneshot::channel::<std::result::Result<(ntex::server::Server, ntex::rt::System), String>>();
    let thread = std::thread::Builder::new()
      .name("cordis-dev-hmr".into())
      .spawn(move || {
        ntex::rt::System::new("cordis-dev-hmr", ntex::rt::DefaultRuntime).block_on(async move {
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
        });
      })
      .map_err(|e| bctx("spawn HMR server thread", e))?;
    let (server, system) = rx.await.map_err(|_| bmsg("HMR server thread terminated before ready"))?.map_err(bmsg)?;
    Ok(Self { addr, server, system, thread: Some(thread) })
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
  let env = load_cli_env_for_config_with_process_env(&opts.config.path, &opts.env, env_map).map_err(|e| bctx("failed to load .env files", e))?;
  run_dev_with_cli_env(opts, &env).await
}

pub async fn run_dev_with_cli_env(opts: DevOptions, env: &CliEnvResult) -> Result<i32> {
  let mut signals = crate::supervisor::ShutdownSignals::new().map_err(|e| bctx("register shutdown signals", e))?;
  run_dev_with_shutdown_signal(opts, env, async move { Some(signals.recv().await) }).await
}

pub async fn run_dev_with_shutdown(opts: DevOptions, env_map: &BTreeMap<String, String>, shutdown: impl std::future::Future<Output = ()>) -> Result<i32> {
  let env = load_cli_env_for_config_with_process_env(&opts.config.path, &opts.env, env_map).map_err(|e| bctx("failed to load .env files", e))?;
  run_dev_with_shutdown_and_cli_env(opts, &env, shutdown).await
}

pub async fn run_dev_with_shutdown_and_cli_env(opts: DevOptions, env: &CliEnvResult, shutdown: impl std::future::Future<Output = ()>) -> Result<i32> {
  run_dev_with_shutdown_signal(opts, env, async move {
    shutdown.await;
    Some(SignalKind::SigInt)
  })
  .await
}

async fn run_dev_with_shutdown_signal(mut opts: DevOptions, env: &CliEnvResult, shutdown: impl std::future::Future<Output = Option<SignalKind>>) -> Result<i32> {
  #[cfg(not(feature = "hmr"))]
  if opts.hmr_port_explicit {
    return Err(bmsg(format!("`--hmr-port {}` requires the `hmr` feature, which is not enabled in this build; rebuild with `--features hmr` or `--features full-services`", opts.hmr_port)));
  }
  if opts.config.mode.is_none() {
    opts.config.mode = Some(env.mode.clone());
  }
  let (specs, mut key) = prepare_builds(&opts.config.path, &opts.build, env, opts.config.env.env_prefix.as_deref(), &opts.config.config_overrides)?;
  let mut extra_trust_keys = Vec::new();
  if key.is_none() && !opts.config.allow_unsigned_wasm && specs.iter().any(|s| s.sign_key_path.is_none()) {
    let kp = MlDsa65Keypair::generate().map_err(|e| bctx("generate ephemeral dev signing key", e))?;
    extra_trust_keys.push(kp.public_key().clone());
    key = Some(Arc::new(kp.secret_key().clone()));
  }
  let env_map = env.loaded.env.as_map();
  if !specs.is_empty() {
    let sum = build_all_plugins_with_signing_and_env(&specs, opts.build.jobs, key.clone(), Some(env_map)).await;
    print_build_summary(&sum);
    if !sum.all_succeeded() {
      return Ok(1);
    }
  }
  let svc = build_logger(&opts.config).map_err(bmsg)?;
  let rt = NativeRuntime::boot_with_env_and_trust_keys(&opts.config, &svc.logger("cordis"), None, &extra_trust_keys).await.map_err(bmsg)?;

  let win = Duration::from_millis(opts.debounce_ms.max(10));
  let max_wait = win.saturating_mul(4);

  let fs = Fs::new();
  let _fs_mount = fs.mount("file:", Arc::new(LocalFs::new())).map_err(bmsg)?;

  #[cfg(feature = "hmr")]
  let hmr = if !opts.no_hmr {
    let hmr = WasmHmr::new(rt.ctx().clone(), rt.wasm_loader().clone(), HmrConfig { debounce: win, max_wait, ..Default::default() });
    for p in rt.include().wasm_plugins().all() {
      let _ = hmr.register(&p.path, p.component, (*p.manifest).clone(), Some(p.observer));
    }
    Some(hmr)
  } else {
    None
  };

  #[cfg(feature = "hmr")]
  let hmr_server = if let Some(ref hmr) = hmr {
    let mut watch_candidates: Vec<PathBuf> = Vec::new();
    let cfg_path = Path::new(&opts.config.path);
    let cfg_base = cfg_path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    if let Ok(canon_base) = std::fs::canonicalize(cfg_base) {
      watch_candidates.push(canon_base);
    }
    for p in rt.include().wasm_plugins().all() {
      if let Some(parent) = p.path.parent().filter(|d| !d.as_os_str().is_empty())
        && let Ok(canon_parent) = std::fs::canonicalize(parent)
      {
        watch_candidates.push(canon_parent);
      }
    }
    watch_candidates.sort_by(|a, b| a.components().count().cmp(&b.components().count()).then_with(|| a.cmp(b)));
    #[cfg(feature = "template")]
    let child_template_svc = if rt.ctx().get_service::<cordis_template::TemplateService>().is_none() {
      rt.include().children().into_iter().find_map(|(_, f)| f.ctx().get_service::<cordis_template::TemplateService>())
    } else {
      None
    };
    let mut watched_dirs: HashSet<PathBuf> = HashSet::with_capacity(watch_candidates.len());
    for dir in watch_candidates {
      if dir.ancestors().any(|anc| watched_dirs.contains(anc)) {
        continue;
      }
      if let Ok(url) = Url::from_directory_path(&dir)
        && let Ok(watcher) = hmr.watch_dir(&fs, url)
      {
        #[cfg(feature = "template")]
        if let Some(ref tpl_svc) = child_template_svc {
          hmr.attach_template_watcher(watcher, tpl_svc.cache());
        }
        #[cfg(not(feature = "template"))]
        let _ = watcher;
        watched_dirs.insert(dir);
      }
    }
    let ctrl = HmrHttpControl::new(hmr.clone());
    let srv = HmrServerHandle::start(opts.hmr_port, ctrl).await?;
    println!("HMR server listening on http://{}", srv.addr);
    Some(srv)
  } else {
    None
  };

  #[cfg(not(feature = "hmr"))]
  if !opts.no_hmr {
    eprintln!("cordis dev warning: HMR is unavailable in this build (missing `hmr` feature); rebuild with `--features hmr` or `--features full-services` to enable hot reload");
  }

  let cap = specs.len().saturating_mul(4).clamp(64, 1024);
  let (tx, rx) = mpsc::channel::<usize>(cap);
  let overflow = Arc::new(AtomicBool::new(false));
  let fs_debounce_ms = (opts.debounce_ms / 4).clamp(10, 40);
  let mut ws = Vec::new();
  for (idx, sp) in specs.iter().enumerate() {
    if let Ok(canon) = std::fs::canonicalize(&sp.source_dir)
      && let Ok(url) = Url::from_directory_path(&canon)
    {
      let filter = try_source_watch_filter(sp.toolchain, sp.watch_extensions.clone(), sp.ignore_dirs.iter().cloned().collect(), &sp.watch_ignore)?;
      if let Ok(w) = fs.watch(url, WatchOptions { debounce_ms: Some(fs_debounce_ms), filter: Some(filter) }) {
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
  let (sc, kc, jobs, live_env) = (specs, key, opts.build.jobs, rt.live_env());
  #[cfg(feature = "hmr")]
  let (hmr_bg, include_bg) = (hmr.clone(), rt.include().clone());
  #[cfg(not(feature = "hmr"))]
  let no_hmr_bg = opts.no_hmr;
  let task = tokio::spawn(async move {
    let deb = WatchDebouncer::with_limits(win, max_wait, sc.len().max(1));
    run_debounced_channel_loop(rx, overflow, deb, move |batch| {
      let (sc, kc, live_env) = (sc.clone(), kc.clone(), live_env.clone());
      #[cfg(feature = "hmr")]
      let (hmr_bg, include_bg) = (hmr_bg.clone(), include_bg.clone());
      async move {
        let dirty: Vec<_> = if batch.overflowed { sc } else { batch.items.into_iter().filter_map(|i| sc.get(i).cloned()).collect() };
        if !dirty.is_empty() {
          let dev_env = live_env.snapshot();
          let sum = build_all_plugins_with_signing_and_env(&dirty, jobs, kc, Some(dev_env.as_ref())).await;
          print_build_summary(&sum);
          #[cfg(feature = "hmr")]
          if let Some(ref hmr_bg) = hmr_bg {
            let mut rebuilt = Vec::new();
            for (outcome, spec) in sum.outcomes.iter().zip(dirty.iter()) {
              match outcome {
                PluginBuildOutcome::Success(s) => rebuilt.push(s.output_path.to_string_lossy().into_owned()),
                PluginBuildOutcome::Failed { id, error } => {
                  let canon_path = std::fs::canonicalize(&spec.output_path).unwrap_or_else(|_| spec.output_path.clone());
                  let path = canon_path.to_string_lossy().into_owned();
                  let env = hmr_bg.publish_event(ReloadEvent::Failed {
                    path: path.clone(),
                    error: ReloadError { phase: ReloadErrorPhase::Compile, plugin_name: id.clone(), path, message: error.to_string(), fiber_ids: Vec::new() },
                  });
                  log_hmr_reload_events(std::slice::from_ref(&env.event));
                }
              }
            }
            if !rebuilt.is_empty() {
              for p in include_bg.wasm_plugins().all() {
                if hmr_bg.get_component(&p.path).is_none() {
                  let _ = hmr_bg.register(&p.path, p.component, (*p.manifest).clone(), Some(p.observer));
                }
              }
              let events = hmr_bg.reload_paths(&rebuilt).await;
              log_hmr_reload_events(&events);
            }
          }
          #[cfg(not(feature = "hmr"))]
          if !no_hmr_bg && sum.outcomes.iter().any(|o| matches!(o, PluginBuildOutcome::Success(_))) {
            eprintln!("cordis dev warning: plugin(s) rebuilt, but HMR is unavailable in this build (missing `hmr` feature); restart `cordis` to apply changes or rebuild with `--features hmr`");
          }
        }
        true
      }
    })
    .await;
  });

  let sig = shutdown.await;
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
    if let Some(hmr) = hmr {
      hmr.dispose();
    }
  }
  rt.shutdown(sig).await;
  Ok(0)
}
