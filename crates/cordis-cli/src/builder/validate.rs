use super::*;

pub(crate) fn check_plugin_build_toolchains(
  cfg_val: &ConfigValue, base: &Path, penv: &BTreeMap<String, String>, target: Option<&str>, checks: &mut Vec<DoctorCheck>, missing_targets: &mut Vec<(String, PathBuf, String)>,
) {
  use crate::commands::{dcheck, dcheck_with_fix};
  use CheckStatus::*;
  let Ok(builds) = extract_plugin_builds(cfg_val).map_err(|e| checks.push(dcheck("builds", Fail, e.to_string()))) else { return };
  let Ok(target_triple) = target.map(validate_wasm_build_target).transpose().map_err(|e| checks.push(dcheck("target", Fail, e))) else { return };
  let target_triple = target_triple.unwrap_or(DEFAULT_WASM_BUILD_TARGET);
  for (i, build) in builds.iter().enumerate() {
    let (name, src) = (format!("toolchain:{}", build.id.as_deref().unwrap_or(&format!("plugin-{i}"))), resolve_relative_path(base, &build.source));
    if let Some(prog) = build.build.first() {
      let prog_name = Path::new(prog).file_name().and_then(|n| n.to_str()).unwrap_or(prog);
      let is_shell_wrapper = matches!(prog_name.to_ascii_lowercase().as_str(), "sh" | "bash" | "make" | "cmd" | "cmd.exe" | "powershell" | "pwsh");
      checks.push(if find_executable(prog, &src, penv).is_none() {
        dcheck_with_fix(&name, Fail, format!("missing custom build binary `{prog}` in PATH"), Some(format!("Install `{prog}` or update the `build` command in cordis.yml")), None, false)
      } else if is_shell_wrapper {
        let hint = detect_plugin_toolchain(&src).map_or_else(
          || "Migrate to a built-in `toolchain` preset (rust, c, cpp, go, js, ts, python) in cordis.yml so `cordis doctor` can verify real compiler binaries".to_owned(),
          |detected| format!("Migrate from custom `{prog}` wrapper to `toolchain: {detected}` in cordis.yml so `cordis doctor` can verify real compiler binaries"),
        );
        dcheck_with_fix(&name, Warn, format!("custom build uses shell/make wrapper `{prog}`; compiler binaries cannot be verified"), Some(hint), None, false)
      } else {
        dcheck(&name, Pass, format!("custom build command ready ({prog})"))
      });
      continue;
    }
    let Ok(tc) = resolve_plugin_toolchain(build.toolchain, &src).map_err(|e| checks.push(dcheck(&name, Fail, e.to_string()))) else { continue };
    let req = preset_required_binaries(tc);
    let missing: Vec<&str> = req.iter().filter(|p| find_toolchain_executable(p, &src, penv).is_none()).map(String::as_str).collect();
    if !missing.is_empty() {
      let m = missing.join(", ");
      checks.push(dcheck_with_fix(
        &name,
        Fail,
        format!("toolchain={tc} missing required tool(s): {m}"),
        Some(format!("Install the missing build tool(s) ({m}) and ensure they are on PATH")),
        None,
        false,
      ));
    } else if tc == PluginToolchain::Rust {
      match check_rust_wasm_target(&src, penv, target_triple) {
        Ok(_) => checks.push(dcheck(&name, Pass, format!("toolchain={tc} ready ({}, target={target_triple})", req.join(", ")))),
        Err((missing_target, msg)) => {
          missing_target.then(|| missing_targets.push((name.clone(), src, target_triple.to_owned())));
          let hint = if missing_target { format!("Install Rust target `{target_triple}` via rustup") } else { format!("Ensure `rustc` is installed and target `{target_triple}` is available") };
          checks.push(dcheck_with_fix(&name, Fail, format!("toolchain={tc} {msg}"), Some(hint), Some(format!("rustup target add {target_triple}")), missing_target));
        }
      }
    } else {
      checks.push(dcheck(&name, Pass, format!("toolchain={tc} ready ({})", req.join(", "))));
    }
  }
}
const DOCTOR_TOOL_TIMEOUT: Duration = Duration::from_secs(30);
const DOCTOR_INSTALL_TIMEOUT: Duration = Duration::from_secs(300);
fn run_safe_tool(bin: &Path, args: &[&str], penv: &BTreeMap<String, String>, timeout: Duration) -> BuildResult<(std::process::ExitStatus, Vec<u8>, Vec<u8>)> {
  let mut cmd = std::process::Command::new(bin);
  cmd.args(args).env_clear().envs(penv.iter().filter(|(k, _)| k.eq_ignore_ascii_case("PATH") || k.eq_ignore_ascii_case("TMPDIR") || !is_dangerous_env_key(k)));
  let prog = bin.to_string_lossy();
  run_command_bounded_sync(&mut cmd, &prog, timeout, MAX_CMD_OUTPUT_BYTES)
}
pub(crate) fn install_rust_wasm_target(src: &Path, penv: &BTreeMap<String, String>, target: &str) -> Result<String, String> {
  let valid = validate_wasm_build_target(target)?;
  let rustup_bin = find_executable("rustup", src, penv).ok_or_else(|| format!("missing required tool `rustup` in PATH to install target `{valid}`"))?;
  let (status, _, stderr) =
    run_safe_tool(&rustup_bin, &["target", "add", valid], penv, DOCTOR_INSTALL_TIMEOUT).map_err(|e| format!("failed to execute `{}` target add {valid}: {e}", rustup_bin.display()))?;
  let false = status.success() else { return Ok(format!("installed Rust target `{valid}`")) };
  let detail = String::from_utf8_lossy(&stderr);
  Err(if detail.trim().is_empty() { format!("`rustup target add {valid}` exited with {status}") } else { format!("`rustup target add {valid}` failed: {}", detail.trim()) })
}
fn check_rust_wasm_target(src: &Path, penv: &BTreeMap<String, String>, target: &str) -> Result<String, (bool, String)> {
  let rustc_bin = find_executable("rustc", src, penv).ok_or_else(|| (false, format!("missing required tool `rustc` in PATH to verify target `{target}`")))?;
  let hint = format!("ensure target `{target}` is installed (`rustup target add {target}`)");
  let (status, stdout, stderr) =
    run_safe_tool(&rustc_bin, &["--print", "sysroot"], penv, DOCTOR_TOOL_TIMEOUT).map_err(|e| (false, format!("failed to execute `{}` --print sysroot: {e} ({hint})", rustc_bin.display())))?;
  let true = status.success() else {
    let detail = String::from_utf8_lossy(&stderr);
    let d = detail.trim();
    return Err((false, format!("`rustc --print sysroot` exited with {status}{}{d}; {hint}", if d.is_empty() { "" } else { ": " })));
  };
  let sysroot = String::from_utf8_lossy(&stdout).trim().to_owned();
  ensure(!sysroot.is_empty(), || (false, format!("`rustc --print sysroot` returned empty output; {hint}")))?;
  if Path::new(&sysroot).join("lib").join("rustlib").join(target).is_dir() {
    Ok(sysroot)
  } else {
    Err((true, format!("missing Rust target `{target}` in sysroot `{sysroot}`; run `rustup target add {target}`")))
  }
}
#[cfg(windows)]
pub(super) const NODE_BIN_SUFFIXES: &[&str] = &[".cmd", ".exe", ""];
#[cfg(not(windows))]
pub(super) const NODE_BIN_SUFFIXES: &[&str] = &[""];

pub(super) fn append_bin_suffix<'a>(prog: &'a str, suffix: &str) -> std::borrow::Cow<'a, str> {
  if suffix.is_empty() || prog.ends_with(suffix) { std::borrow::Cow::Borrowed(prog) } else { std::borrow::Cow::Owned(format!("{prog}{suffix}")) }
}

fn with_exe_suffix(path: PathBuf, prog: &str) -> Option<PathBuf> {
  let false = path.is_file() else { return Some(path) };
  let ext = std::env::consts::EXE_SUFFIX;
  (!ext.is_empty() && !prog.ends_with(ext)).then(|| PathBuf::from(format!("{}{ext}", path.display()))).filter(|q| q.is_file())
}

fn non_empty_env_path(env_var: &impl Fn(&str) -> Option<std::ffi::OsString>, key: &str) -> Option<PathBuf> {
  let raw = env_var(key)?;
  if let Some(s) = raw.to_str() {
    let trimmed = s.trim();
    (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
  } else {
    (!raw.is_empty()).then(|| PathBuf::from(raw))
  }
}

fn find_local_node_bin(prog: &str, source_dir: &Path) -> Option<PathBuf> {
  let canon_src = std::fs::canonicalize(source_dir).ok()?;
  let bin_dir = source_dir.join("node_modules").join(".bin");
  for suffix in NODE_BIN_SUFFIXES {
    let name = append_bin_suffix(prog, suffix);
    let cand = bin_dir.join(name.as_ref());
    if let Ok(resolved) = canonicalize_under_canon_root(&canon_src, &cand, false)
      && resolved.is_file()
    {
      return Some(resolved);
    }
  }
  None
}

fn find_in_path_env(prog: &str, env_var: &impl Fn(&str) -> Option<std::ffi::OsString>) -> Option<PathBuf> {
  env_var("PATH").filter(|s| !s.is_empty()).and_then(|pv| std::env::split_paths(&pv).find_map(|d| with_exe_suffix(d.join(prog), prog)))
}

fn find_executable(prog: &str, source_dir: &Path, penv: &BTreeMap<String, String>) -> Option<PathBuf> {
  let false = prog.contains(['/', '\\']) else { return with_exe_suffix(resolve_relative_path(source_dir, prog), prog) };
  find_in_path_env(prog, &|k| penv.get(k).map(std::ffi::OsString::from))
}

pub(super) fn resolve_preset_executable(prog: &str, source_dir: &Path, env_var: impl Fn(&str) -> Option<std::ffi::OsString>) -> Option<PathBuf> {
  if matches!(prog, "jco" | "tsc")
    && let Some(local) = find_local_node_bin(prog, source_dir)
  {
    return Some(local);
  }
  if prog == "componentize-py"
    && let Some(venv) = non_empty_env_path(&env_var, "VIRTUAL_ENV")
  {
    #[cfg(windows)]
    let bin_dirs: &[&str] = &["Scripts", "bin"];
    #[cfg(not(windows))]
    let bin_dirs: &[&str] = &["bin"];
    for sub in bin_dirs {
      if let Some(found) = with_exe_suffix(venv.join(sub).join(prog), prog) {
        return Some(found);
      }
    }
  }
  if matches!(prog, "clang" | "clang++")
    && let Some(sdk) = non_empty_env_path(&env_var, "WASI_SDK_PATH")
    && let Some(found) = with_exe_suffix(sdk.join("bin").join(prog), prog)
  {
    return Some(found);
  }
  find_in_path_env(prog, &env_var)
}

fn find_toolchain_executable(prog: &str, source_dir: &Path, penv: &BTreeMap<String, String>) -> Option<PathBuf> {
  resolve_preset_executable(prog, source_dir, |k| penv.get(k).map(std::ffi::OsString::from))
}
pub(super) const PRESET_BUILD_HOST_ENV_ALLOWLIST: &[&str] = &[
  "PATH", "HOME", "USER", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "TERM", "SYSTEMROOT", "WINDIR", "RUSTUP_HOME", "CARGO_TARGET_DIR", "WASI_SDK_PATH", "GOPATH", "GOMODCACHE", "GOCACHE",
  "VIRTUAL_ENV",
];
pub(super) const CARGO_METADATA_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const MAX_CARGO_METADATA_BYTES: usize = MAX_CMD_OUTPUT_BYTES * 4;
const MAX_PLUGIN_MANIFESTS: usize = 128;
fn check_no_cargo_config(dir: &Path, lbl: &str, pol: &impl Fn(String) -> BuildError) -> BuildResult<()> {
  let cargo_dir = match cordis_fs::open_dir_nofollow(&dir.join(".cargo")) {
    Ok(d) => d,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
    Err(e) if e.kind() == std::io::ErrorKind::NotADirectory && cordis_fs::open_dir_nofollow(dir).and_then(|d| d.symlink_metadata(".cargo")).is_ok_and(|m| !m.file_type().is_symlink()) => {
      return Ok(());
    }
    Err(_) => return Err(pol(format!("forbidden symlinked `.cargo` in {lbl}"))),
  };
  [("config.toml", ".cargo/config.toml"), ("config", ".cargo/config")]
    .into_iter()
    .try_for_each(|(n, r)| ensure(cargo_dir.symlink_metadata(n).is_err(), || pol(format!("forbidden Cargo config `{r}` in {lbl}"))))
}
fn collect_override_paths_from_toml(text: &str, include_ws_deps: bool) -> Vec<(String, String)> {
  let Ok(val) = toml::from_str::<toml::Value>(text) else { return Vec::new() };
  let mut out = Vec::new();
  let mut push_tbl = |tbl: &toml::map::Map<String, toml::Value>, pfx: &str| {
    out.extend(tbl.iter().filter_map(|(k, v)| v.get("path").and_then(toml::Value::as_str).map(|p| (format!("{pfx} `{k}`"), p.to_owned()))));
  };
  val.get("patch").and_then(toml::Value::as_table).into_iter().flatten().for_each(|(src, tbl)| tbl.as_table().into_iter().for_each(|t| push_tbl(t, &format!("patch.{src}"))));
  val.get("replace").and_then(toml::Value::as_table).into_iter().for_each(|rep| push_tbl(rep, "replace"));
  include_ws_deps.then(|| val.get("workspace").and_then(|w| w.get("dependencies")).and_then(toml::Value::as_table).into_iter().for_each(|d| push_tbl(d, "workspace.dependencies")));
  out
}
fn verified_local_cordis_sdk_dep(root: &Path, dep_raw: &Path, home: Option<&Path>) -> Option<(PathBuf, PathBuf)> {
  let canon_dep = std::fs::canonicalize(dep_raw).ok()?;
  let true = canon_dep.is_dir() else { return None };
  let mpath = canonicalize_under_canon_root(&canon_dep, &canon_dep.join("Cargo.toml"), true).ok()?;
  let val: toml::Value = toml::from_str(&cordis_fs::read_bounded_string_nofollow(&mpath, MAX_CONFIG_FILE_BYTES).ok()?).ok()?;
  let true = val.get("package").and_then(|p| p.get("name")).and_then(toml::Value::as_str) == Some("cordis-package-sdk") else { return None };
  root.ancestors().skip(1).take_while(|a| home != Some(*a)).find_map(|anc| {
    (canon_dep.starts_with(anc)
      && canonicalize_under_canon_root(anc, &anc.join("Cargo.toml"), true)
        .ok()
        .and_then(|am| cordis_fs::read_bounded_string_nofollow(&am, MAX_CONFIG_FILE_BYTES).ok())
        .and_then(|at| toml::from_str::<toml::Value>(&at).ok())
        .and_then(|v| v.get("workspace").cloned())
        .is_some())
    .then(|| (anc.to_path_buf(), canon_dep.clone()))
  })
}
const DEFAULT_CRATES_IO_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index";
#[derive(Default, Deserialize)]
struct CargoLockFile {
  #[serde(default)]
  package: Vec<CargoLockPackage>,
}
#[derive(Deserialize)]
struct CargoLockPackage {
  name: String,
  version: String,
  #[serde(default)]
  source: Option<String>,
  #[serde(default)]
  checksum: Option<String>,
}
type LockChecksums = HashMap<(String, String, Option<String>), String>;
fn load_cargo_lock_checksums(ws_root: &Path, pol: &impl Fn(String) -> BuildError) -> BuildResult<LockChecksums> {
  let lock_path = canonicalize_under_canon_root(ws_root, &ws_root.join("Cargo.lock"), true).map_err(|e| map_confine(e, "workspace Cargo.lock", "workspace root", pol))?;
  let text = cordis_fs::read_bounded_string_nofollow(&lock_path, MAX_CARGO_METADATA_BYTES).map_err(|e| pol(format!("read Cargo.lock: {e}")))?;
  let parsed: CargoLockFile = toml::from_str(&text).map_err(|e| pol(format!("parse Cargo.lock: {e}")))?;
  Ok(parsed.package.into_iter().filter_map(|p| p.checksum.filter(|c| !c.trim().is_empty()).map(|c| ((p.name, p.version, p.source), c))).collect())
}
fn is_allowed_external_crate(pkg: &CargoMetadataPackage, lock_checksums: &LockChecksums, allowed_crates: &[AllowedRustCratePolicy]) -> bool {
  let (Some(name), Some(version), Some(src)) = (pkg.name.as_deref(), pkg.version.as_deref(), pkg.source.as_deref()) else { return false };
  let Some(lock_sum) = lock_checksums.get(&(name.to_owned(), version.to_owned(), Some(src.to_owned()))) else { return false };
  allowed_crates.iter().any(|e| {
    let cs = e.checksum.trim();
    cs.len() == 64 && cs.bytes().all(|b| b.is_ascii_hexdigit()) && e.name.trim() == name && e.version.trim() == version && lock_sum.eq_ignore_ascii_case(cs)
  })
}
fn reachable_package_ids(meta: &CargoMetadata, root_manifest: &Path) -> Option<HashSet<String>> {
  let resolve = meta.resolve.as_ref()?;
  let root_id = meta.packages.iter().find_map(|p| {
    let mp = p.manifest_path.as_deref()?;
    let canon = std::fs::canonicalize(mp).unwrap_or_else(|_| PathBuf::from(mp));
    (canon == root_manifest).then(|| p.id.clone()).flatten()
  })?;
  let deps_by_id: HashMap<&str, &[String]> = resolve.nodes.iter().map(|n| (n.id.as_str(), n.dependencies.as_slice())).collect();
  let (mut seen, mut q) = (HashSet::from([root_id.clone()]), VecDeque::from([root_id]));
  while let Some(cur) = q.pop_front() {
    for dep in deps_by_id.get(cur.as_str()).copied().unwrap_or_default() {
      if seen.insert(dep.clone()) {
        q.push_back(dep.clone());
      }
    }
  }
  Some(seen)
}
fn inspect_metadata_packages(
  packages: &[CargoMetadataPackage], reachable: Option<&HashSet<String>>, lock_checksums: &LockChecksums, allowed_crates: &[AllowedRustCratePolicy], pol: &impl Fn(String) -> BuildError,
) -> BuildResult<()> {
  for pkg in packages {
    if let Some(ids) = reachable
      && pkg.id.as_deref().is_some_and(|id| !ids.contains(id))
    {
      continue;
    }
    let name = pkg.name.as_deref().unwrap_or("<unknown>");
    let ver = pkg.version.as_deref().unwrap_or("<unknown>");
    let pkg_lbl = pkg.id.as_deref().map_or_else(|| format!("{name} {ver}"), str::to_owned);
    if let Some(src) = pkg.source.as_deref() {
      let allowed = is_allowed_external_crate(pkg, lock_checksums, allowed_crates);
      if src.starts_with("git+") {
        ensure(allowed, || pol(format!("git dependency `{pkg_lbl}` ({src}) is forbidden")))?;
      } else if src != DEFAULT_CRATES_IO_SOURCE {
        ensure(allowed, || pol(format!("non-default registry dependency `{pkg_lbl}` ({src}) is forbidden")))?;
      }
      check_forbidden_targets(&pkg.targets, allowed, &format!("dependency `{pkg_lbl}`"), true, pol)?;
    } else {
      check_forbidden_targets(&pkg.targets, false, &format!("crate `{pkg_lbl}`"), false, pol)?;
    }
  }
  Ok(())
}
fn check_forbidden_targets(targets: &[CargoMetadataTarget], allowed: bool, scope: &str, external: bool, pol: &impl Fn(String) -> BuildError) -> BuildResult<()> {
  let hint = if external { "; add a pinned entry (name, version, checksum) to `allowed_crates` in cordis.yml to permit audited crates" } else { "" };
  for kind in targets.iter().flat_map(|t| &t.kind) {
    if kind == "custom-build" {
      ensure(allowed, || pol(format!("custom package.build is forbidden in {scope}{hint}")))?;
    } else if kind == "proc-macro" {
      ensure(allowed, || pol(format!("proc-macro crates are forbidden in {scope}{hint}")))?;
    }
  }
  Ok(())
}
pub(super) fn validate_rust_plugin_source_with_artifact(dir: &Path, id: &str, allowed_crates: &[AllowedRustCratePolicy]) -> BuildResult<Option<String>> {
  let pol = |reason: String| BuildError::Policy(PluginPolicyError { path: format!("{id} ({})", dir.display()), reason });
  let root = std::fs::canonicalize(dir).map_err(|e| pol(format!("cannot canonicalize source dir: {e}")))?;
  ensure(root.is_dir(), || pol("source path is not a directory".into()))?;
  let home = std::env::var_os("HOME").and_then(|h| std::fs::canonicalize(h).ok());
  check_no_cargo_config(&root, &format!("crate `{}`", root.display()), &pol)?;
  root.ancestors().skip(1).take_while(|a| home.as_deref() != Some(*a)).try_for_each(|anc| check_no_cargo_config(anc, &format!("ancestor `{}`", anc.display()), &pol))?;
  let inside = |base: &Path, t: &Path, lbl: &str, scope: &str| canonicalize_under_canon_root(base, t, true).map_err(|e| map_confine(e, lbl, scope, &pol));
  let root_manifest = inside(&root, &root.join("Cargo.toml"), &format!("crate `{}` Cargo.toml", root.display()), "crate root")?;
  let root_toml = cordis_fs::read_bounded_string_nofollow(&root_manifest, MAX_CONFIG_FILE_BYTES).map_err(|e| pol(e.to_string()))?;
  let meta = run_cargo_metadata(&root_manifest).map_err(pol)?;
  let ws_raw = PathBuf::from(&meta.workspace_root);
  let ws_root = std::fs::canonicalize(&ws_raw).unwrap_or(ws_raw);
  let (enclosing_ws, mut pkg_by_dir) = (ws_root != root, HashMap::<PathBuf, CargoMetadataPackage>::new());
  let lock_checksums = if allowed_crates.is_empty() || !ws_root.join("Cargo.lock").is_file() { LockChecksums::new() } else { load_cargo_lock_checksums(&ws_root, &pol)? };
  let reachable = enclosing_ws.then(|| reachable_package_ids(&meta, &root_manifest)).flatten();
  inspect_metadata_packages(&meta.packages, reachable.as_ref(), &lock_checksums, allowed_crates, &pol)?;
  let (confinement_root, scope_label) = if enclosing_ws { (ws_root.as_path(), "workspace root") } else { (root.as_path(), "plugin root") };
  let index_local_pkgs = |pkgs: Vec<CargoMetadataPackage>, map: &mut HashMap<PathBuf, CargoMetadataPackage>| {
    for pkg in pkgs {
      if pkg.source.is_some() {
        continue;
      }
      let Some(k) = pkg.manifest_path.as_deref().and_then(|s| Path::new(s).parent()).map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())) else { continue };
      map.entry(k).or_insert(pkg);
    }
  };
  index_local_pkgs(meta.packages, &mut pkg_by_dir);
  let (mut visited, mut queue, mut allowed_sdk_ws) = (HashSet::new(), VecDeque::from([root.clone()]), None::<PathBuf>);
  if enclosing_ws
    && let Ok(ws_m) = inside(confinement_root, &ws_root.join("Cargo.toml"), "workspace Cargo.toml", scope_label)
    && let Ok(ws_text) = cordis_fs::read_bounded_string_nofollow(&ws_m, MAX_CONFIG_FILE_BYTES)
  {
    collect_override_paths_from_toml(&ws_text, false)
      .into_iter()
      .try_for_each(|(dlbl, dp)| (queue.push_back(inside(confinement_root, &ws_root.join(&dp), &format!("workspace {dlbl}"), scope_label)?), Ok::<_, BuildError>(())).1)?;
  }
  loop {
    while let Some(cdir) = queue.pop_front() {
      let true = visited.insert(cdir.clone()) else { continue };
      ensure(visited.len() <= MAX_PLUGIN_MANIFESTS, || pol(format!("exceeds {} manifests", MAX_PLUGIN_MANIFESTS)))?;
      let lbl = format!("crate `{}`", cdir.display());
      let Some(active_confinement) = cdir.starts_with(confinement_root).then(|| confinement_root.to_path_buf()).or_else(|| allowed_sdk_ws.as_ref().filter(|s| cdir.starts_with(s)).cloned()) else {
        return Err(pol(format!("{lbl} escapes {scope_label}")));
      };
      check_no_cargo_config(&cdir, &lbl, &pol)?;
      for anc in cdir.ancestors().skip(1).take_while(|a| a.starts_with(&active_confinement)) {
        check_no_cargo_config(anc, &format!("ancestor `{}`", anc.display()), &pol)?;
        let false = anc == active_confinement else { break };
      }
      ensure(cordis_fs::open_dir_nofollow(&cdir).map_err(|e| pol(format!("{lbl} unreadable: {e}")))?.symlink_metadata("build.rs").is_err(), || pol(format!("build.rs is forbidden in {lbl}")))?;
      let mpath = inside(&cdir, &cdir.join("Cargo.toml"), &format!("{lbl} Cargo.toml"), "crate root")?;
      let text = if cdir == root { root_toml.clone() } else { cordis_fs::read_bounded_string_nofollow(&mpath, MAX_CONFIG_FILE_BYTES).map_err(|e| pol(e.to_string()))? };
      if !pkg_by_dir.contains_key(&cdir) {
        let sub = run_cargo_metadata(&mpath).map_err(pol)?;
        inspect_metadata_packages(&sub.packages, None, &lock_checksums, allowed_crates, &pol)?;
        index_local_pkgs(sub.packages, &mut pkg_by_dir);
      }
      if let Some(pkg) = pkg_by_dir.get(&cdir) {
        check_forbidden_targets(&pkg.targets, false, &lbl, false, &pol)?;
      }
      let pkg_deps = pkg_by_dir.get(&cdir).into_iter().flat_map(|p| &p.dependencies).filter_map(|d| Some((format!("dependency `{}`", d.name.as_deref()?), PathBuf::from(d.path.as_deref()?))));
      let override_deps = collect_override_paths_from_toml(&text, cdir == root).into_iter().map(|(dlbl, dp)| (dlbl, cdir.join(dp)));
      for (dlbl, dep_raw) in pkg_deps.chain(override_deps) {
        let c = match canonicalize_under_canon_root(&active_confinement, &dep_raw, true) {
          Ok(c) => c,
          Err(ConfineError::Escapes) if pkg_by_dir.contains_key(&cdir) && active_confinement == confinement_root => {
            let Some((sdk_ws, sdk_dir)) = verified_local_cordis_sdk_dep(&root, &dep_raw, home.as_deref()) else { return Err(pol(format!("{dlbl} escapes {scope_label}"))) };
            allowed_sdk_ws = Some(sdk_ws);
            sdk_dir
          }
          Err(e) => return Err(map_confine(e, &dlbl, scope_label, &pol)),
        };
        (!visited.contains(&c)).then(|| queue.push_back(c));
      }
    }
    if enclosing_ws {
      break;
    }
    let mut next: Vec<PathBuf> = pkg_by_dir.keys().filter(|d| !visited.contains(*d) && d.starts_with(confinement_root)).cloned().collect();
    if next.is_empty() {
      next = pkg_by_dir.keys().filter(|d| !visited.contains(*d)).cloned().collect();
    }
    if next.is_empty() {
      break;
    }
    next.sort();
    queue.extend(next);
  }
  Ok(pkg_by_dir.get(&root).and_then(wasm_filename_from_pkg))
}
