use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use cordis_fs::{ConfineError, GlobMatcher, WatchFilter, canonicalize_under_canon_root, has_traversal_or_abs, non_empty_parent, resolve_relative_path};
use cordis_integrity::MlDsa65SecretKey;
use tokio::process::Command;
use tokio::sync::Semaphore;

use crate::decl::build_types::DEFAULT_IGNORED_WATCH_DIRS;
use crate::decl::build_types::{
  BuildRunOptions, DEFAULT_WIT_WORLD, MAX_CONFIG_FILE_BYTES, MAX_WASM_FILE_BYTES, PluginBuildConfig, PluginPolicyError, PluginToolchain, load_secret_key, resolve_wasm_signing_plugin_name,
  validate_secret_key_permissions, validate_wit_world,
};
use cordis_package_wasm::{WasmSignedEnvelope, encode_wasm_envelope, sign_wasm_artifact, validate_wasm_component_header, wasm_signature_sidecar_path};

use crate::decl::build_types::write_file_atomic;

type Result<T> = std::result::Result<T, BuildError>;

const MAX_PLUGIN_MANIFESTS: usize = 128;

const PRESET_BUILD_HOST_ENV_ALLOWLIST: &[&str] =
  &["PATH", "HOME", "USER", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "TERM", "SYSTEMROOT", "WINDIR", "RUSTUP_HOME", "CARGO_TARGET_DIR", "SSL_CERT_FILE", "SSL_CERT_DIR"];

fn host_cargo_target_dir() -> Option<std::ffi::OsString> {
  std::env::var_os("CARGO_TARGET_DIR").filter(|v| !v.is_empty())
}

fn resolve_cargo_target_root(spec: &ResolvedPluginBuild, env_map: Option<&BTreeMap<String, String>>) -> PathBuf {
  let raw = if spec.uses_preset_build {
    host_cargo_target_dir().map(PathBuf::from)
  } else {
    env_map.and_then(|m| m.get("CARGO_TARGET_DIR")).filter(|v| !v.is_empty()).map(PathBuf::from).or_else(|| host_cargo_target_dir().map(PathBuf::from))
  };
  raw.map(|p| resolve_relative_path(&spec.source_dir, p)).unwrap_or_else(|| spec.source_dir.join("target"))
}

fn apply_preset_build_env(cmd: &mut Command) {
  cmd.env_clear();
  for key in PRESET_BUILD_HOST_ENV_ALLOWLIST {
    if let Some(val) = std::env::var_os(key)
      && (*key != "CARGO_TARGET_DIR" || !val.is_empty())
    {
      cmd.env(key, val);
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
  pub explicit_id: Option<String>,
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
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum PackageBuild {
  Bool(bool),
  Other(serde::de::IgnoredAny),
}

#[derive(Default, serde::Deserialize)]
struct CargoPackage {
  name: Option<String>,
  build: Option<PackageBuild>,
}

#[derive(Default, serde::Deserialize)]
struct CargoLib {
  name: Option<String>,
  #[serde(rename = "proc-macro", alias = "proc_macro")]
  proc_macro: Option<bool>,
  #[serde(default, rename = "crate-type", alias = "crate_type")]
  crate_type: Vec<String>,
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum CargoDepSpec {
  Table { path: Option<String>, workspace: Option<bool> },
  Other(serde::de::IgnoredAny),
}

impl CargoDepSpec {
  fn path(&self) -> Option<&str> {
    match self {
      Self::Table { path: Some(p), .. } => Some(p.as_str()),
      _ => None,
    }
  }
  fn is_workspace(&self) -> bool {
    matches!(self, Self::Table { workspace: Some(true), .. })
  }
}

#[derive(Default, serde::Deserialize)]
struct CargoWorkspace {
  members: Option<Vec<String>>,
  #[serde(default)]
  exclude: Vec<String>,
  #[serde(default)]
  dependencies: BTreeMap<String, CargoDepSpec>,
}

#[derive(Default, serde::Deserialize)]
struct CargoTargetDeps {
  #[serde(default)]
  dependencies: BTreeMap<String, CargoDepSpec>,
  #[serde(default, rename = "dev-dependencies", alias = "dev_dependencies")]
  dev_dependencies: BTreeMap<String, CargoDepSpec>,
  #[serde(default, rename = "build-dependencies", alias = "build_dependencies")]
  build_dependencies: BTreeMap<String, CargoDepSpec>,
}

#[derive(Default, serde::Deserialize)]
struct CargoManifest {
  package: Option<CargoPackage>,
  lib: Option<CargoLib>,
  workspace: Option<CargoWorkspace>,
  #[serde(default)]
  dependencies: BTreeMap<String, CargoDepSpec>,
  #[serde(default, rename = "dev-dependencies", alias = "dev_dependencies")]
  dev_dependencies: BTreeMap<String, CargoDepSpec>,
  #[serde(default, rename = "build-dependencies", alias = "build_dependencies")]
  build_dependencies: BTreeMap<String, CargoDepSpec>,
  #[serde(default)]
  target: BTreeMap<String, CargoTargetDeps>,
  #[serde(default)]
  patch: BTreeMap<String, BTreeMap<String, CargoDepSpec>>,
  #[serde(default)]
  replace: BTreeMap<String, CargoDepSpec>,
}

pub fn detect_plugin_toolchain(dir: &Path) -> Option<PluginToolchain> {
  dir.join("Cargo.toml").is_file().then_some(PluginToolchain::Rust)
}

pub fn resolve_plugin_toolchain(cfg: Option<PluginToolchain>, dir: &Path) -> Result<PluginToolchain> {
  match cfg {
    Some(PluginToolchain::Auto) | None => detect_plugin_toolchain(dir).ok_or_else(|| {
      bmsg(format!(
        "unable to auto-detect plugin toolchain in `{}`; specify `toolchain: rust` \
         or configure an explicit `build: [...]` command in cordis.yml",
        dir.display()
      ))
    }),
    Some(tc) => Ok(tc),
  }
}

fn resolve_cargo_wasm_filename(source_dir: &Path) -> Option<String> {
  let raw = cordis_fs::read_bounded_string_nofollow(&source_dir.join("Cargo.toml"), MAX_CONFIG_FILE_BYTES).ok()?;
  let parsed: CargoManifest = toml::from_str(&raw).ok()?;
  let name = parsed.lib.as_ref().and_then(|l| l.name.as_deref()).or_else(|| parsed.package.as_ref().and_then(|p| p.name.as_deref()))?.trim();
  if name.is_empty() {
    return None;
  }
  Some(format!("{}.wasm", name.replace('-', "_")))
}

pub fn preset_build_steps(tc: PluginToolchain, _dir: &Path, target: &str, _world: &str, release: bool, _output: &Path) -> Vec<Vec<String>> {
  match tc {
    PluginToolchain::Auto | PluginToolchain::Rust => {
      vec![argv(&format!("cargo build --target {target}{}", if release { " --release" } else { "" }))]
    }
  }
}

pub fn preset_required_binaries(tc: PluginToolchain, dir: &Path) -> Vec<String> {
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
    PluginToolchain::Rust => (&["Cargo.toml", "Cargo.lock"], &["rs", "toml", "wit"]),
    PluginToolchain::Auto => (
      &["Cargo.toml", "Cargo.lock", "Makefile", "CMakeLists.txt", "go.mod", "go.sum", "pyproject.toml", "package.json", "tsconfig.json", "build.zig", "build.zig.zon"],
      &["rs", "toml", "wit", "go", "py", "c", "h", "cc", "cpp", "cxx", "hpp", "zig", "ts", "mts", "cts", "js", "mjs", "cjs", "wat", "json", "yaml", "yml"],
    ),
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
  Ok(WatchFilter::Predicate(Arc::new(move |rel: &str, is_dir: bool| {
    if is_dir {
      let norm = rel.replace('\\', "/");
      let t = norm.trim_start_matches("./").trim_start_matches('/');
      !t.is_empty() && !t.split('/').any(|s| DEFAULT_IGNORED_WATCH_DIRS.contains(&s) || extra_ignore.contains(s)) && !m.as_ref().is_some_and(|g| g.is_match(t))
    } else {
      matches_source_watch_path_with_filters(rel, tc, &extra_ext, &extra_ignore, m.as_ref())
    }
  })))
}

fn push_path_deps(t: &BTreeMap<String, CargoDepSpec>, pfx: &str, out: &mut Vec<(String, String)>) {
  for (n, v) in t {
    if let Some(dp) = v.path() {
      out.push((format!("{pfx} `{n}`"), dp.to_owned()));
    }
  }
}

fn collect_override_path_deps(parsed: &CargoManifest, out: &mut Vec<(String, String)>) {
  for (src, t) in &parsed.patch {
    push_path_deps(t, &format!("patch.{src}"), out);
  }
  push_path_deps(&parsed.replace, "replace", out);
}

fn walk_dep_tables(parsed: &CargoManifest, mut visit: impl FnMut(&str, &BTreeMap<String, CargoDepSpec>)) {
  for (s, t) in [("dependencies", &parsed.dependencies), ("dev-dependencies", &parsed.dev_dependencies), ("build-dependencies", &parsed.build_dependencies)] {
    visit(s, t);
  }
  for (cfg, td) in &parsed.target {
    for (s, t) in [("dependencies", &td.dependencies), ("dev-dependencies", &td.dev_dependencies), ("build-dependencies", &td.build_dependencies)] {
      visit(&format!("target.{cfg}.{s}"), t);
    }
  }
}

fn collect_local_path_deps(parsed: &CargoManifest, include_workspace_deps: bool, out: &mut Vec<(String, String)>) {
  walk_dep_tables(parsed, |pfx, t| push_path_deps(t, pfx, out));
  if include_workspace_deps && let Some(ref ws) = parsed.workspace {
    push_path_deps(&ws.dependencies, "workspace.dependencies", out);
  }
  collect_override_path_deps(parsed, out);
}

fn collect_workspace_inherited_deps(parsed: &CargoManifest, out: &mut Vec<(String, String)>) {
  walk_dep_tables(parsed, |pfx, t| {
    for (n, v) in t {
      if v.is_workspace() {
        out.push((format!("{pfx} `{n}`"), n.clone()));
      }
    }
  });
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

fn load_workspace_manifests(root: &Path, excludes: &[String], members: &[String], pol: &impl Fn(String) -> BuildError) -> Result<Vec<PathBuf>> {
  let member_m = GlobMatcher::try_new(members).map_err(|e| pol(format!("invalid workspace glob: {e}")))?;
  let ex_m = (!excludes.is_empty()).then(|| GlobMatcher::try_new(excludes)).transpose().map_err(|e| pol(format!("invalid workspace exclude glob: {e}")))?;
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
    let mut seen = HashSet::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((cur, rel_prefix)) = stack.pop() {
      let Ok(rd) = std::fs::read_dir(&cur) else {
        continue;
      };
      for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else {
          continue;
        };
        if !ft.is_dir() && !ft.is_symlink() {
          continue;
        }
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
          continue;
        };
        if DEFAULT_IGNORED_WATCH_DIRS.contains(&name) {
          continue;
        }
        let rel = if rel_prefix.is_empty() { name.to_owned() } else { format!("{rel_prefix}/{name}") };
        if excluded(&rel) {
          continue;
        }
        let path = entry.path();
        if member_m.is_match(&rel) && path.is_dir() {
          let canon = canonicalize_under_canon_root(root, &path, true).map_err(|e| match e {
            ConfineError::Escapes => pol(format!("workspace member `{}` escapes plugin root", path.display())),
            ConfineError::BaseIo(err) | ConfineError::TargetIo(err) => pol(format!("workspace dir `{}` unreadable: {err}", path.display())),
          })?;
          if seen.insert(canon) && path.join("Cargo.toml").is_file() {
            dirs.push(path.clone());
          }
        }
        if ft.is_dir() {
          stack.push((path, rel));
        }
      }
    }
  }
  Ok(dirs)
}

fn load_confined_cargo_manifest(dir: &Path) -> Option<CargoManifest> {
  let m = canonicalize_under_canon_root(dir, &dir.join("Cargo.toml"), true).ok()?;
  let text = cordis_fs::read_bounded_string_nofollow(&m, MAX_CONFIG_FILE_BYTES).ok()?;
  toml::from_str(&text).ok()
}

fn find_ancestor_workspace<T>(root: &Path, home: Option<&Path>, mut visit: impl FnMut(&Path, CargoManifest) -> std::ops::ControlFlow<Option<T>>) -> Option<T> {
  for anc in root.ancestors().skip(1) {
    if home == Some(anc) {
      break;
    }
    let Some(parsed) = load_confined_cargo_manifest(anc) else { continue };
    if parsed.workspace.is_none() {
      continue;
    }
    if let std::ops::ControlFlow::Break(res) = visit(anc, parsed) {
      return res;
    }
  }
  None
}

fn find_enclosing_workspace_root(root: &Path, home: Option<&Path>, pol: &impl Fn(String) -> BuildError) -> Option<(PathBuf, CargoManifest)> {
  if load_confined_cargo_manifest(root)?.workspace.is_some() {
    return None;
  }
  find_ancestor_workspace(root, home, |anc, parsed| {
    let Some(ws) = parsed.workspace.as_ref() else {
      return std::ops::ControlFlow::Break(None);
    };
    let Some(members) = ws.members.as_deref() else {
      return std::ops::ControlFlow::Break(None);
    };
    if members.is_empty() || members.iter().any(|raw| has_traversal_or_abs(Path::new(raw))) {
      return std::ops::ControlFlow::Break(None);
    }
    let Ok(member_dirs) = load_workspace_manifests(anc, &ws.exclude, members, pol) else {
      return std::ops::ControlFlow::Break(None);
    };
    if member_dirs.iter().any(|md| canonicalize_under_canon_root(anc, md, true).ok().as_deref() == Some(root)) {
      std::ops::ControlFlow::Break(Some((anc.to_path_buf(), parsed)))
    } else {
      std::ops::ControlFlow::Break(None)
    }
  })
}

fn verified_local_cordis_sdk_dep(root: &Path, dep_raw: &Path, home: Option<&Path>) -> Option<(PathBuf, PathBuf)> {
  let canon_dep = std::fs::canonicalize(dep_raw).ok()?;
  if !canon_dep.is_dir() || load_confined_cargo_manifest(&canon_dep)?.package.as_ref().and_then(|p| p.name.as_deref()) != Some("cordis-package-sdk") {
    return None;
  }
  find_ancestor_workspace(
    root,
    home,
    |anc, _| {
      if canon_dep.starts_with(anc) { std::ops::ControlFlow::Break(Some((anc.to_path_buf(), canon_dep.clone()))) } else { std::ops::ControlFlow::Continue(()) }
    },
  )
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
  let enclosing_ws = find_enclosing_workspace_root(&root, home.as_deref(), &pol);
  let confinement_root = enclosing_ws.as_ref().map_or(root.as_path(), |(p, _)| p.as_path());
  let scope_label = if enclosing_ws.is_some() { "workspace root" } else { "plugin root" };
  let inside = |base: &Path, t: &Path, lbl: &str, root_lbl: &str| -> Result<PathBuf> {
    canonicalize_under_canon_root(base, t, true).map_err(|e| match e {
      ConfineError::Escapes => pol(format!("{lbl} escapes {root_lbl}")),
      ConfineError::BaseIo(err) | ConfineError::TargetIo(err) => pol(format!("{lbl} unreadable: {err}")),
    })
  };
  let mut allowed_sdk_ws: Option<PathBuf> = None;
  let (mut visited, mut queue) = (HashSet::new(), VecDeque::from([root.clone()]));
  let mut ws_path_deps: HashMap<String, String> = HashMap::new();
  if let Some((ref ws_root, ref ws_parsed)) = enclosing_ws {
    let mut ws_overrides = Vec::new();
    collect_override_path_deps(ws_parsed, &mut ws_overrides);
    for (dlbl, dp) in ws_overrides {
      let c = inside(confinement_root, &ws_root.join(&dp), &format!("workspace {dlbl}"), scope_label)?;
      queue.push_back(c);
    }
    if let Some(ref ws) = ws_parsed.workspace {
      for (n, v) in &ws.dependencies {
        if let Some(dp) = v.path() {
          ws_path_deps.insert(n.clone(), dp.to_owned());
        }
      }
    }
  }
  while let Some(cdir) = queue.pop_front() {
    if !visited.insert(cdir.clone()) {
      continue;
    }
    if visited.len() > MAX_PLUGIN_MANIFESTS {
      return Err(pol(format!("exceeds {MAX_PLUGIN_MANIFESTS} manifests")));
    }
    let lbl = format!("crate `{}`", cdir.display());
    let active_confinement: PathBuf = if cdir.starts_with(confinement_root) {
      confinement_root.to_path_buf()
    } else if let Some(ref sdk_ws) = allowed_sdk_ws
      && cdir.starts_with(sdk_ws)
    {
      sdk_ws.clone()
    } else {
      return Err(pol(format!("{lbl} escapes {scope_label}")));
    };
    check_no_cargo_config(&cdir, &lbl, &pol)?;
    for anc in cdir.ancestors().skip(1) {
      if !anc.starts_with(&active_confinement) {
        break;
      }
      check_no_cargo_config(anc, &format!("ancestor `{}`", anc.display()), &pol)?;
      if anc == active_confinement {
        break;
      }
    }
    let cap_cdir = cordis_fs::open_dir_nofollow(&cdir).map_err(|e| pol(format!("{lbl} unreadable: {e}")))?;
    if cap_cdir.symlink_metadata("build.rs").is_ok() {
      return Err(pol(format!("build.rs is forbidden in {lbl}")));
    }
    let mpath = inside(&cdir, &cdir.join("Cargo.toml"), &format!("{lbl} Cargo.toml"), "crate root")?;
    let parsed: CargoManifest =
      toml::from_str(&cordis_fs::read_bounded_string_nofollow(&mpath, MAX_CONFIG_FILE_BYTES).map_err(|e| pol(e.to_string()))?).map_err(|e| pol(format!("invalid {lbl} Cargo.toml: {e}")))?;
    if parsed.package.as_ref().and_then(|p| p.build.as_ref()).is_some_and(|b| !matches!(b, PackageBuild::Bool(false))) {
      return Err(pol(format!("custom package.build is forbidden in {lbl}")));
    }
    if parsed.lib.as_ref().is_some_and(|l| l.proc_macro == Some(true) || l.crate_type.iter().any(|t| t.trim().eq_ignore_ascii_case("proc-macro"))) {
      return Err(pol(format!("proc-macro crates are forbidden in {lbl}")));
    }
    if cdir == root
      && let Some(ref ws) = parsed.workspace
      && let Some(ref members) = ws.members
    {
      for raw in members {
        if has_traversal_or_abs(Path::new(raw)) {
          return Err(pol(format!("workspace member `{raw}` escapes {scope_label}")));
        }
      }
      if !members.is_empty() {
        for md in load_workspace_manifests(&cdir, &ws.exclude, members, &pol)? {
          let c = inside(&cdir, &md, &format!("workspace member `{}`", md.display()), "workspace root")?;
          if !visited.contains(&c) {
            queue.push_back(c);
          }
        }
      }
    }
    let mut deps = Vec::new();
    collect_local_path_deps(&parsed, cdir == root, &mut deps);
    for (dlbl, dp) in deps {
      let dep_joined = cdir.join(&dp);
      let c = match canonicalize_under_canon_root(&active_confinement, &dep_joined, true) {
        Ok(c) => c,
        Err(ConfineError::Escapes) => {
          if active_confinement == confinement_root
            && let Some((sdk_ws, sdk_dir)) = verified_local_cordis_sdk_dep(&root, &dep_joined, home.as_deref())
          {
            allowed_sdk_ws = Some(sdk_ws);
            sdk_dir
          } else {
            return Err(pol(format!("{dlbl} escapes {scope_label}")));
          }
        }
        Err(ConfineError::BaseIo(err) | ConfineError::TargetIo(err)) => return Err(pol(format!("{dlbl} unreadable: {err}"))),
      };
      if !visited.contains(&c) {
        queue.push_back(c);
      }
    }
    if active_confinement == confinement_root && !ws_path_deps.is_empty() {
      let mut ws_inherited = Vec::new();
      collect_workspace_inherited_deps(&parsed, &mut ws_inherited);
      for (dlbl, dep_key) in ws_inherited {
        if let Some(dp) = ws_path_deps.get(&dep_key) {
          let c = inside(confinement_root, &confinement_root.join(dp), &format!("{dlbl} (workspace.dependencies)"), scope_label)?;
          if !visited.contains(&c) {
            queue.push_back(c);
          }
        }
      }
    }
  }
  Ok(())
}

pub fn is_allowed_preset_compiler(program: &str) -> bool {
  matches!(program, "cargo")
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
pub fn atomic_write_wasm_signature(dest: &Path, env: &WasmSignedEnvelope) -> Result<PathBuf> {
  let sp = wasm_signature_sidecar_path(dest);
  write_file_atomic(&sp, &encode_wasm_envelope(env).map_err(bmsg)?, "wasm signature").map_err(bmsg)?;
  Ok(sp)
}

pub fn resolve_plugin_builds(base: &Path, cfgs: &[PluginBuildConfig], opts: &BuildRunOptions) -> Result<Vec<ResolvedPluginBuild>> {
  let join = |p: &str| resolve_relative_path(base, p);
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
      let explicit_id = c.id.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(String::from);
      let id = explicit_id.clone().unwrap_or_else(|| format!("plugin-{i}"));
      Ok(ResolvedPluginBuild {
        id,
        explicit_id,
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

type ResolvedBuildStep = (PathBuf, String, Vec<String>);
type PreparedBuildPlan = (Option<PathBuf>, Vec<ResolvedBuildStep>);

pub async fn build_single_plugin_with_signing_and_env(spec: &ResolvedPluginBuild, cli_key: Option<Arc<MlDsa65SecretKey>>, env_map: Option<&BTreeMap<String, String>>) -> Result<PluginBuildSuccess> {
  let start = Instant::now();
  let prep_spec = spec.clone();
  let prep_env = env_map.cloned();
  let (cargo_target_root, resolved_steps) = tokio::task::spawn_blocking(move || -> Result<PreparedBuildPlan> {
    if prep_spec.uses_preset_build {
      validate_polyglot_plugin_source(&prep_spec, prep_spec.command_steps())?;
    }
    if prep_spec.uses_default_cargo {
      validate_rust_plugin_source(&prep_spec.source_dir, &prep_spec.id)?;
    }
    if let Some(dir) = non_empty_parent(&prep_spec.output_path) {
      std::fs::create_dir_all(dir).map_err(|e| bctx("create output dir", e))?;
    }
    let cargo_target_root = prep_spec.uses_default_cargo.then(|| resolve_cargo_target_root(&prep_spec, prep_env.as_ref()));
    let mut steps = Vec::with_capacity(prep_spec.command_steps().len());
    for step in prep_spec.command_steps() {
      let Some((prog, args)) = step.split_first() else {
        continue;
      };
      steps.push((PathBuf::from(prog), prog.clone(), args.to_vec()));
    }
    Ok((cargo_target_root, steps))
  })
  .await
  .map_err(|e| bmsg(format!("build preparation task failed: {e}")))??;

  for (resolved_prog, prog, args) in resolved_steps {
    let mut cmd = Command::new(&resolved_prog);
    cmd.args(&args).current_dir(&spec.source_dir);
    if spec.uses_preset_build {
      apply_preset_build_env(&mut cmd);
    } else if let Some(env) = env_map {
      for (k, v) in env {
        cmd.env(k, v);
      }
    }
    if spec.uses_default_cargo
      && prog == "cargo"
      && let Some(ref target_root) = cargo_target_root
    {
      cmd.env("CARGO_TARGET_DIR", target_root);
    }
    let out = cmd.output().await.map_err(|e| bmsg(format!("spawn `{prog}`: {e}")))?;
    if !out.status.success() {
      let stderr = String::from_utf8_lossy(&out.stderr);
      let stdout = String::from_utf8_lossy(&out.stdout);
      let detail = match (stderr.trim(), stdout.trim()) {
        ("", "") => out.status.to_string(),
        (e, "") => e.to_owned(),
        ("", o) => o.to_owned(),
        (e, o) => format!("{e}\n{o}"),
      };
      return Err(bmsg(format!("plugin {:?} failed (`{prog}`): {detail}", spec.id)));
    }
  }

  let post_spec = spec.clone();
  let (byte_len, signed) = tokio::task::spawn_blocking(move || -> Result<(usize, bool)> {
    let src = if let Some(ref art) = post_spec.artifact_path {
      Some(art.clone())
    } else if post_spec.uses_default_cargo {
      let Some(target_root) = cargo_target_root.as_deref() else {
        return Err(bmsg("cargo target root missing for default cargo build"));
      };
      let dir = target_root.join(&post_spec.target).join(if post_spec.release { "release" } else { "debug" });
      let artifact = if let Some(expected_name) = resolve_cargo_wasm_filename(&post_spec.source_dir) {
        let expected = dir.join(&expected_name);
        if expected.is_file() {
          expected
        } else {
          return Err(bmsg(format!("expected .wasm artifact `{expected_name}` for {:?} not found in {}", post_spec.id, dir.display())));
        }
      } else {
        std::fs::read_dir(&dir)
          .ok()
          .into_iter()
          .flatten()
          .flatten()
          .map(|e| e.path())
          .find(|p| p.extension().and_then(|e| e.to_str()) == Some("wasm"))
          .ok_or_else(|| bmsg(format!("no .wasm artifact for {:?} in {}", post_spec.id, dir.display())))?
      };
      Some(artifact)
    } else {
      None
    };
    let bytes = match src {
      Some(p) => {
        let b = cordis_fs::read_bounded_bytes(&p, MAX_WASM_FILE_BYTES).map_err(|e| bctx("read artifact", e))?;
        atomic_write_wasm(&post_spec.output_path, &b)?;
        b
      }
      None => {
        let b = cordis_fs::read_bounded_bytes(&post_spec.output_path, MAX_WASM_FILE_BYTES).map_err(|e| bctx("read output", e))?;
        validate_wasm_component_header(Some(&post_spec.output_path), &b).map_err(bmsg)?;
        b
      }
    };
    let sk = match (&post_spec.sign_key_path, cli_key) {
      (Some(p), _) => {
        validate_secret_key_permissions(p).map_err(bmsg)?;
        Some(Arc::new(load_secret_key(p).map_err(bmsg)?))
      }
      (None, k) => k,
    };
    let signed = if let Some(key) = sk {
      let plugin_name = resolve_wasm_signing_plugin_name(&post_spec.output_path, None, post_spec.explicit_id.as_deref());
      atomic_write_wasm_signature(&post_spec.output_path, &sign_wasm_artifact(&key, &bytes, plugin_name, None).map_err(bmsg)?)?;
      true
    } else {
      false
    };
    Ok((bytes.len(), signed))
  })
  .await
  .map_err(|e| bmsg(format!("build finalization task failed: {e}")))??;
  Ok(PluginBuildSuccess { id: spec.id.clone(), output_path: spec.output_path.clone(), bytes: byte_len, duration_ms: start.elapsed().as_millis() as u64, signed })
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
        let Ok(_p) = sem.acquire_owned().await else {
          return PluginBuildOutcome::Failed { id: spec.id, error: bmsg("build semaphore closed") };
        };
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
