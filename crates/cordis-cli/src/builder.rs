use crate::cli::{BuildOptions, CliOutputOptions, validate_wasm_build_target};
use crate::commands::{CheckStatus, DoctorCheck};
use crate::config::{WorkerConfig, extract_plugin_builds, resolve_config_sync};
use crate::env::{CliEnvResult, EnvLoadOptions, is_dangerous_env_key, load_cli_env_for_config, resolve_base_process_env};
use crate::signing::{
  AllowedRustCratePolicy, BuildRunOptions, PluginBuildConfig, PluginPolicyError, PluginToolchain, load_secret_key, load_trust_store_from_paths_with_fallback, validate_wit_world, write_file_atomic,
};
use crate::wasm_host::load_confined_sidecar_manifest;
use crate::{DEFAULT_DEV_DEBOUNCE_MS, DEFAULT_WASM_BUILD_TARGET, DEFAULT_WIT_WORLD, MAX_CMD_OUTPUT_BYTES, MAX_CONFIG_FILE_BYTES, MAX_WASM_FILE_BYTES, ensure};
use cordis_fs::{
  ConfineError, GlobMatcher, WatchFilter, canonicalize_best_effort, canonicalize_under_canon_root, create_dir_all_nofollow, non_empty_parent, normalize_confined_rel_path, parent_dir_or_dot,
  resolve_relative_path,
};
use cordis_integrity::{Blake3Hash, MlDsa65PublicKey, MlDsa65SecretKey};
use cordis_package_wasm::{encode_wasm_envelope, sign_wasm_artifact, validate_wasm_component_header, wasm_signature_sidecar_path};
use cordis_spec::value::ConfigValue;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::{io::AsyncReadExt, sync::Semaphore};
pub(crate) type BuildResult<T> = std::result::Result<T, BuildError>;
pub const DEFAULT_BUILD_CMD_TIMEOUT: Duration = Duration::from_secs(600);
fn read_stream_bounded_sync<R: Read>(mut reader: R, max_bytes: usize) -> std::io::Result<Vec<u8>> {
  let mut out = Vec::new();
  std::io::copy(&mut reader.by_ref().take(max_bytes as u64), &mut out)?;
  std::io::copy(&mut reader, &mut std::io::sink())?;
  Ok(out)
}
async fn read_stream_bounded<R: tokio::io::AsyncRead + Unpin>(mut reader: R, max_bytes: usize) -> std::io::Result<Vec<u8>> {
  let mut out = Vec::new();
  tokio::io::copy(&mut (&mut reader).take(max_bytes as u64), &mut out).await?;
  tokio::io::copy(&mut reader, &mut tokio::io::sink()).await?;
  Ok(out)
}
pub fn resolve_plugin_toolchain(cfg: Option<PluginToolchain>, dir: &Path) -> BuildResult<PluginToolchain> {
  match cfg {
    Some(PluginToolchain::Auto) | None => detect_plugin_toolchain(dir)
      .ok_or_else(|| bmsg(format!("unable to auto-detect plugin toolchain in `{}`; specify `toolchain: rust` or configure an explicit `build: [...]` command in cordis.yml", dir.display()))),
    Some(tc) => Ok(tc),
  }
}
pub fn preset_build_steps(tc: PluginToolchain, target: &str, release: bool) -> Vec<Vec<String>> {
  match tc {
    PluginToolchain::Auto | PluginToolchain::Rust => {
      let mut step = vec!["cargo".into(), "build".into(), "--frozen".into(), "--offline".into(), "--target".into(), target.into()];
      release.then(|| step.push("--release".into()));
      vec![step]
    }
  }
}
pub fn preset_required_binaries(tc: PluginToolchain) -> Vec<String> {
  let mut bins = Vec::new();
  preset_build_steps(tc, "wasm32-wasip2", false).into_iter().filter_map(|s| s.into_iter().next()).for_each(|p| _ = (!bins.contains(&p)).then(|| bins.push(p)));
  bins
}
pub async fn build_single_plugin_with_signing_and_env(
  spec: &ResolvedPluginBuild, cli_key: Option<Arc<MlDsa65SecretKey>>, env_map: Option<&BTreeMap<String, String>>,
) -> BuildResult<PluginBuildSuccess> {
  build_single_plugin_with_timeout(spec, cli_key, env_map, DEFAULT_BUILD_CMD_TIMEOUT, MAX_CMD_OUTPUT_BYTES).await
}
pub(crate) async fn build_plugin_for_doctor_async(base: &Path, cfg: &PluginBuildConfig, target: Option<&str>, env_map: &BTreeMap<String, String>) -> Result<String, String> {
  let opts = BuildRunOptions { target: target.unwrap_or(DEFAULT_WASM_BUILD_TARGET).to_owned(), ..Default::default() };
  let spec = resolve_plugin_builds(base, std::slice::from_ref(cfg), &opts).map_err(|e| e.to_string())?.into_iter().next().ok_or_else(|| "no plugin build spec resolved".to_owned())?;
  let step_env = (!spec.uses_preset_build).then(|| env_map.clone());
  let ok = build_single_plugin_with_signing_and_env(&spec, None, step_env.as_ref()).await.map_err(|e| e.to_string())?;
  Ok(format!("built {} -> {} ({} bytes{})", ok.id, ok.output_path.display(), ok.bytes, if ok.signed { ", signed" } else { "" }))
}
fn resolve_cargo_target_root(spec: &ResolvedPluginBuild, env_map: Option<&BTreeMap<String, String>>) -> PathBuf {
  let host = || std::env::var_os("CARGO_TARGET_DIR").filter(|v| !v.is_empty()).map(PathBuf::from);
  let raw = if spec.uses_preset_build { host() } else { env_map.and_then(|m| m.get("CARGO_TARGET_DIR")).filter(|v| !v.is_empty()).map(PathBuf::from).or_else(host) };
  raw.map(|p| resolve_relative_path(&spec.source_dir, p)).unwrap_or_else(|| spec.source_dir.join("target"))
}
#[doc(hidden)]
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct CargoMetadata {
  pub workspace_root: String,
  pub target_directory: Option<String>,
  pub packages: Vec<CargoMetadataPackage>,
  pub resolve: Option<CargoMetadataResolve>,
}
#[doc(hidden)]
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct CargoMetadataResolve {
  pub nodes: Vec<CargoMetadataResolveNode>,
}
#[doc(hidden)]
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct CargoMetadataResolveNode {
  pub id: String,
  pub dependencies: Vec<String>,
}
#[doc(hidden)]
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct CargoMetadataPackage {
  pub id: Option<String>,
  pub name: Option<String>,
  pub version: Option<String>,
  pub source: Option<String>,
  pub manifest_path: Option<String>,
  pub targets: Vec<CargoMetadataTarget>,
  pub dependencies: Vec<CargoMetadataDep>,
}
#[doc(hidden)]
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct CargoMetadataTarget {
  pub name: Option<String>,
  pub kind: Vec<String>,
}
#[doc(hidden)]
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct CargoMetadataDep {
  pub name: Option<String>,
  pub path: Option<String>,
}
#[doc(hidden)]
pub fn parse_cargo_metadata_json(bytes: &[u8]) -> std::result::Result<CargoMetadata, String> {
  ensure(bytes.len() <= MAX_CARGO_METADATA_BYTES, || format!("cargo metadata output exceeds maximum allowed size of {MAX_CARGO_METADATA_BYTES} bytes"))?;
  std::str::from_utf8(bytes).map_err(|e| format!("parse cargo metadata JSON: {e}"))?;
  let meta: CargoMetadata = serde_json::from_slice(bytes).map_err(|e| format!("parse cargo metadata JSON: {e}"))?;
  ensure(!meta.workspace_root.is_empty(), || "cargo metadata missing workspace_root".to_owned())?;
  Ok(meta)
}
fn run_cargo_metadata(manifest_path: &Path) -> std::result::Result<CargoMetadata, String> {
  let cargo = std::env::var_os("CARGO").filter(|v| !v.is_empty()).unwrap_or_else(|| "cargo".into());
  let mut cmd = std::process::Command::new(cargo);
  cmd.env_clear().envs(preset_build_host_env()).args(["metadata", "--frozen", "--offline", "--format-version", "1", "--manifest-path"]).arg(manifest_path);
  let (status, out_bytes, err_bytes) = run_command_bounded_sync(&mut cmd, "cargo metadata", CARGO_METADATA_TIMEOUT, MAX_CARGO_METADATA_BYTES + 1).map_err(|e| e.to_string())?;
  ensure(status.success(), || format!("cargo metadata failed: {}", String::from_utf8_lossy(&err_bytes).trim()))?;
  parse_cargo_metadata_json(&out_bytes)
}
pub(crate) fn try_source_watch_filter(tc: PluginToolchain, watch: &[String], extra_ext: Vec<String>, extra_ignore: HashSet<String>, watch_ignore: &[String]) -> BuildResult<WatchFilter> {
  let wm = (!watch.is_empty()).then(|| GlobMatcher::try_new(watch).map_err(|e| bctx("invalid watch glob", e))).transpose()?;
  let im = (!watch_ignore.is_empty()).then(|| GlobMatcher::try_new(watch_ignore).map_err(|e| bctx("invalid watch_ignore glob", e))).transpose()?;
  Ok(WatchFilter::Predicate(Arc::new(move |rel: &str, is_dir: bool| {
    if is_dir { allowed_watch_rel(rel, &extra_ignore, im.as_ref()).is_some() } else { matches_source_watch_path_with_globs(rel, tc, wm.as_ref(), &extra_ext, &extra_ignore, im.as_ref()) }
  })))
}
pub(crate) fn prepare_builds(
  path: &str, opts: &BuildRunOptions, env: &CliEnvResult, env_prefix: Option<&str>, config_overrides: &[(String, String)],
) -> BuildResult<(Vec<ResolvedPluginBuild>, Option<Arc<MlDsa65SecretKey>>)> {
  let p = Path::new(path);
  let resolved = resolve_config_sync(p, env, env_prefix, config_overrides).map_err(bmsg)?;
  let specs = resolve_plugin_builds(parent_dir_or_dot(p), &extract_plugin_builds(&resolved.value)?, opts)?;
  let key = opts.sign_key.as_deref().map(|k| load_secret_key(Path::new(k)).map(Arc::new)).transpose().map_err(bmsg)?;
  Ok((specs, key))
}
pub(crate) async fn load_env_async(path: &str, env_opts: &EnvLoadOptions, env_map: Option<&BTreeMap<String, String>>) -> BuildResult<CliEnvResult> {
  let (path, env_opts, env_map) = (path.to_owned(), env_opts.clone(), env_map.cloned());
  crate::blocking(move || load_cli_env_for_config(&path, &env_opts, env_map.as_ref()).map_err(|e| bctx("failed to load .env files", e)), |e| bctx("env load task failed", e)).await
}
fn cmd_err(verb: &str, prog: &str, detail: impl fmt::Display) -> BuildError {
  bmsg(format!("{verb} `{prog}`: {detail}"))
}
fn cmd_timeout_err(prog: &str, timeout: Duration) -> BuildError {
  bmsg(format!("command `{prog}` timed out after {}ms", timeout.as_millis()))
}
fn take_pipe<T>(pipe: Option<T>, prog: &str, name: &str) -> BuildResult<T> {
  pipe.ok_or_else(|| cmd_err("spawn", prog, format!("missing {name} pipe")))
}
#[doc(hidden)]
pub fn run_command_bounded_sync(cmd: &mut std::process::Command, prog: &str, timeout: Duration, max_output_bytes: usize) -> BuildResult<(std::process::ExitStatus, Vec<u8>, Vec<u8>)> {
  cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
  let mut child = cmd.spawn().map_err(|e| cmd_err("spawn", prog, e))?;
  let (stdout, stderr) = (take_pipe(child.stdout.take(), prog, "stdout")?, take_pipe(child.stderr.take(), prog, "stderr")?);
  let out_t = std::thread::spawn(move || read_stream_bounded_sync(stdout, max_output_bytes));
  let err_t = std::thread::spawn(move || read_stream_bounded_sync(stderr, max_output_bytes));
  let cleanup = |child: &mut std::process::Child, out_t: std::thread::JoinHandle<_>, err_t: std::thread::JoinHandle<_>| {
    let _ = (child.kill(), child.wait(), out_t.join(), err_t.join());
  };
  let deadline = Instant::now() + timeout;
  let status = loop {
    match child.try_wait() {
      Ok(Some(st)) => break st,
      Ok(None) => {
        let now = Instant::now();
        let false = now >= deadline else { return (cleanup(&mut child, out_t, err_t), Err(cmd_timeout_err(prog, timeout))).1 };
        std::thread::sleep(Duration::from_millis(5).min(deadline - now));
      }
      Err(e) => return (cleanup(&mut child, out_t, err_t), Err(cmd_err("run", prog, e))).1,
    }
  };
  let join_pipe = |h: std::thread::JoinHandle<std::io::Result<Vec<u8>>>, lbl: &str| h.join().map_err(|_| cmd_err("run", prog, format!("{lbl} reader panicked")))?.map_err(|e| cmd_err("run", prog, e));
  Ok((status, join_pipe(out_t, "stdout")?, join_pipe(err_t, "stderr")?))
}
pub async fn run_command_bounded(cmd: &mut tokio::process::Command, prog: &str, timeout: Duration, max_output_bytes: usize) -> BuildResult<(std::process::ExitStatus, Vec<u8>, Vec<u8>)> {
  cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
  let mut child = cmd.spawn().map_err(|e| cmd_err("spawn", prog, e))?;
  let (stdout, stderr) = (take_pipe(child.stdout.take(), prog, "stdout")?, take_pipe(child.stderr.take(), prog, "stderr")?);
  let fut = async {
    let (out_res, err_res, wait_res) = tokio::join!(read_stream_bounded(stdout, max_output_bytes), read_stream_bounded(stderr, max_output_bytes), child.wait());
    Ok::<_, std::io::Error>((wait_res?, out_res?, err_res?))
  };
  match tokio::time::timeout(timeout, fut).await {
    Ok(Ok(triple)) => Ok(triple),
    Ok(Err(e)) => Err(cmd_err("run", prog, e)),
    Err(_) => (_ = (child.kill().await, child.wait().await), Err(cmd_timeout_err(prog, timeout))).1,
  }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildError {
  Policy(PluginPolicyError),
  Message(String),
}
#[derive(Debug, Clone)]
pub enum PluginBuildOutcome {
  Success(PluginBuildSuccess),
  Failed { id: String, error: BuildError },
}
impl std::fmt::Display for BuildError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Policy(e) => write!(f, "{e}"),
      Self::Message(m) => f.write_str(m),
    }
  }
}
impl std::error::Error for BuildError {}
impl From<PluginPolicyError> for BuildError {
  fn from(err: PluginPolicyError) -> Self {
    Self::Policy(err)
  }
}
#[derive(Debug, Clone)]
pub struct ResolvedPluginBuild {
  pub id: String,
  pub explicit_id: Option<String>,
  pub project_root: PathBuf,
  pub source_dir: PathBuf,
  pub toolchain: PluginToolchain,
  pub world: String,
  pub sign_key_path: Option<PathBuf>,
  pub watch: Vec<String>,
  pub watch_ignore: Vec<String>,
  pub ignore_dirs: Vec<String>,
  pub watch_extensions: Vec<String>,
  pub output_path: PathBuf,
  pub artifact_path: Option<PathBuf>,
  pub allowed_crates: Vec<AllowedRustCratePolicy>,
  pub command_steps: Vec<Vec<String>>,
  pub uses_default_cargo: bool,
  pub uses_preset_build: bool,
  pub target: String,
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
#[derive(Default)]
pub struct BuildExec<'a> {
  pub cli_env: Option<&'a CliEnvResult>,
  pub process_env: Option<&'a BTreeMap<String, String>>,
  pub output: CliOutputOptions,
}
impl ResolvedPluginBuild {
  pub fn command_steps(&self) -> &[Vec<String>] {
    &self.command_steps
  }
}
impl BuildSummary {
  pub fn all_succeeded(&self) -> bool {
    self.outcomes.iter().all(|o| matches!(o, PluginBuildOutcome::Success(_)))
  }
}
pub fn detect_plugin_toolchain(dir: &Path) -> Option<PluginToolchain> {
  dir.join("Cargo.toml").is_file().then_some(PluginToolchain::Rust)
}
pub fn validate_rust_plugin_source(dir: &Path, id: &str) -> BuildResult<()> {
  validate_rust_plugin_source_with_policy(dir, id, &[])
}
pub fn validate_rust_plugin_source_with_policy(dir: &Path, id: &str, allowed_crates: &[AllowedRustCratePolicy]) -> BuildResult<()> {
  validate_rust_plugin_source_with_artifact(dir, id, allowed_crates).map(|_| ())
}
pub fn is_allowed_preset_compiler(program: &str) -> bool {
  matches!(program, "cargo")
}
pub fn atomic_write_wasm(dest: &Path, bytes: &[u8]) -> BuildResult<()> {
  validate_wasm_component_header(Some(dest), bytes).map_err(|e| bctx("invalid WASM component", e))?;
  write_file_atomic(dest, bytes, "wasm artifact").map_err(bmsg)
}
fn resolve_cli_sign_key_path(p: &str) -> PathBuf {
  let path = Path::new(p);
  if path.is_absolute() { path.to_path_buf() } else { std::env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| resolve_relative_path(&cwd, p)) }
}
fn preset_build_host_env() -> impl Iterator<Item = (&'static str, std::ffi::OsString)> {
  PRESET_BUILD_HOST_ENV_ALLOWLIST.iter().filter_map(|&k| std::env::var_os(k).filter(|v| k != "CARGO_TARGET_DIR" || !v.is_empty()).map(|v| (k, v)))
}
fn wasm_filename_from_pkg(pkg: &CargoMetadataPackage) -> Option<String> {
  let tgt = pkg.targets.iter().find(|t| t.kind.iter().any(|k| matches!(k.as_str(), "cdylib" | "lib")));
  let n = tgt.and_then(|t| t.name.as_deref()).or(pkg.name.as_deref())?.trim();
  (!n.is_empty()).then(|| format!("{}.wasm", n.replace('-', "_")))
}
fn allowed_watch_rel(rel_path: &str, extra_ignore: &HashSet<String>, ignore_matcher: Option<&GlobMatcher>) -> Option<String> {
  let norm = rel_path.replace('\\', "/");
  let t = norm.trim_start_matches("./").trim_start_matches('/');
  (!t.is_empty() && !t.split('/').any(|s| crate::runtime::is_default_ignored_watch_dir(s) || extra_ignore.contains(s)) && !ignore_matcher.is_some_and(|m| m.is_match(t))).then(|| t.to_owned())
}
pub(crate) fn bmsg(m: impl fmt::Display) -> BuildError {
  BuildError::Message(m.to_string())
}
pub(crate) fn bctx(ctx: &str, e: impl fmt::Display) -> BuildError {
  BuildError::Message(format!("{ctx}: {e}"))
}
pub(crate) fn print_build_summary_with_output(sum: &BuildSummary, output: CliOutputOptions) {
  let (out, err) = format_build_summary_lines(sum, output.quiet, output.color.should_color_stdout(), output.color.should_color_stderr());
  out.into_iter().for_each(|l| println!("{l}"));
  err.into_iter().for_each(|l| eprintln!("{l}"));
}
pub fn matches_source_watch_path_with_globs(
  rel_path: &str, _tc: PluginToolchain, watch_matcher: Option<&GlobMatcher>, extra_ext: &[String], extra_ignore: &HashSet<String>, ignore_matcher: Option<&GlobMatcher>,
) -> bool {
  let Some(t) = allowed_watch_rel(rel_path, extra_ignore, ignore_matcher) else { return false };
  let p = Path::new(&t);
  let has_extra_ext = || p.extension().and_then(|e| e.to_str()).is_some_and(|ext| extra_ext.iter().any(|e| e.trim().trim_start_matches('.').eq_ignore_ascii_case(ext)));
  if let Some(wm) = watch_matcher {
    return wm.is_match(&t) || has_extra_ext();
  }
  let false = p.file_name().and_then(|n| n.to_str()).is_some_and(|n| matches!(n, "Cargo.toml" | "Cargo.lock")) else { return true };
  p.extension().and_then(|e| e.to_str()).is_some_and(|ext| matches!(ext.to_ascii_lowercase().as_str(), "rs" | "toml" | "wit")) || has_extra_ext()
}
pub fn matches_source_watch_path_with_filters(rel_path: &str, tc: PluginToolchain, extra_ext: &[String], extra_ignore: &HashSet<String>, ignore_matcher: Option<&GlobMatcher>) -> bool {
  matches_source_watch_path_with_globs(rel_path, tc, None, extra_ext, extra_ignore, ignore_matcher)
}
fn map_confine(e: ConfineError, lbl: &str, scope: &str, pol: &impl Fn(String) -> BuildError) -> BuildError {
  match e {
    ConfineError::Escapes => pol(format!("{lbl} escapes {scope}")),
    ConfineError::BaseIo(err) | ConfineError::TargetIo(err) => pol(format!("{lbl} unreadable: {err}")),
  }
}
pub fn validate_polyglot_plugin_source(spec: &ResolvedPluginBuild, steps: &[Vec<String>]) -> BuildResult<()> {
  let pol = |r: String| BuildError::Policy(PluginPolicyError { path: format!("{} ({})", spec.id, spec.source_dir.display()), reason: r });
  for step in steps {
    let Some(prog) = step.first() else { return Err(pol("preset build step cannot be empty".into())) };
    ensure(!(prog.contains(['/', '\\']) || !is_allowed_preset_compiler(prog)), || {
      pol(format!("preset build command {prog:?} is not an allowed bare host compiler binary; set an explicit `build: [...]` in cordis.yml for custom tools"))
    })?;
  }
  let root = std::fs::canonicalize(&spec.source_dir).map_err(|e| pol(format!("cannot canonicalize plugin source dir: {e}")))?;
  ensure(root.is_dir(), || pol("plugin source path is not a directory".into()))?;
  ["wit", "wit/world.wit", "cordis-plugin.wit", "wit/cordis-plugin.wit"].into_iter().try_for_each(|rel| {
    let cand = spec.source_dir.join(rel);
    std::fs::symlink_metadata(&cand)
      .is_ok()
      .then(|| canonicalize_under_canon_root(&root, &cand, true).map_err(|e| map_confine(e, &format!("WIT path `{rel}`"), "plugin source directory", &pol)))
      .transpose()
      .map(|_| ())
  })
}
fn reconfine_output_path(canon_root: &Path, project_root: &Path, output_path: &Path, id: &str) -> BuildResult<PathBuf> {
  let pol = |reason: String| BuildError::Policy(PluginPolicyError { path: id.to_owned(), reason });
  let rel_raw = if output_path.is_absolute() {
    output_path.strip_prefix(canon_root).or_else(|_| output_path.strip_prefix(project_root)).map_err(|_| pol(format!("output `{}` escapes project root", output_path.display())))?
  } else {
    output_path
  };
  let rel = normalize_confined_rel_path(rel_raw).filter(|p| !p.as_os_str().is_empty()).ok_or_else(|| pol(format!("output `{}` escapes project root", output_path.display())))?;
  let mut cur = canon_root.to_path_buf();
  for comp in rel.components() {
    cur.push(comp);
    if std::fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink()) {
      return Err(pol(format!("output `{}` contains forbidden symlink component", output_path.display())));
    }
  }
  canonicalize_best_effort(&canon_root.join(&rel)).filter(|p| p.starts_with(canon_root) && p != canon_root).ok_or_else(|| pol(format!("output `{}` escapes project root", output_path.display())))
}
fn confine_build_wasm_path(canon_base: &Path, raw: &str, label: &str, id: &str) -> BuildResult<PathBuf> {
  let pol = |reason: String| BuildError::Policy(PluginPolicyError { path: format!("{id} ({raw})"), reason });
  let rel = normalize_confined_rel_path(Path::new(raw.trim())).filter(|p| !p.as_os_str().is_empty()).ok_or_else(|| pol(format!("{label} `{raw}` escapes project root")))?;
  let mut cur = canon_base.to_path_buf();
  for comp in rel.components() {
    cur.push(comp);
    if std::fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink()) {
      return Err(pol(format!("{label} `{raw}` contains forbidden symlink component")));
    }
  }
  canonicalize_best_effort(&canon_base.join(&rel)).filter(|p| p.starts_with(canon_base) && p != canon_base).ok_or_else(|| pol(format!("{label} `{raw}` escapes project root")))
}
pub fn resolve_plugin_builds(base: &Path, cfgs: &[PluginBuildConfig], opts: &BuildRunOptions) -> BuildResult<Vec<ResolvedPluginBuild>> {
  let target = validate_wasm_build_target(&opts.target).map_err(bmsg)?;
  let canon_base = canonicalize_best_effort(base).ok_or_else(|| bmsg(format!("cannot canonicalize project root `{}`", base.display())))?;
  let join = |p: &str| resolve_relative_path(base, p);
  cfgs
    .iter()
    .enumerate()
    .map(|(i, c)| {
      c.validate()?;
      let explicit_id = c.id.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(String::from);
      let id = explicit_id.clone().unwrap_or_else(|| format!("plugin-{i}"));
      let source_dir = join(&c.source);
      let output_path = confine_build_wasm_path(&canon_base, &c.output, "output", &id)?;
      let artifact_path = c.artifact.as_deref().map(|a| confine_build_wasm_path(&canon_base, a, "artifact", &id)).transpose()?;
      let world = validate_wit_world(c.world.as_deref().or(opts.world.as_deref()).unwrap_or(DEFAULT_WIT_WORLD)).map_err(bmsg)?.to_owned();
      let (tc, steps, def_cargo, preset) = if c.build.is_empty() {
        let tc = resolve_plugin_toolchain(c.toolchain, &source_dir)?;
        let st = preset_build_steps(tc, target, opts.release);
        (tc, st, matches!(tc, PluginToolchain::Auto | PluginToolchain::Rust), true)
      } else {
        let tc = match c.toolchain {
          Some(PluginToolchain::Auto) | None => detect_plugin_toolchain(&source_dir).unwrap_or(PluginToolchain::Auto),
          Some(tc) => tc,
        };
        (tc, vec![c.build.clone()], false, false)
      };
      let sign_key_path = c.sign_key.as_deref().map(join).or_else(|| opts.sign_key.as_deref().map(resolve_cli_sign_key_path));
      let (watch, watch_ignore, ignore_dirs, watch_extensions, allowed_crates) = (c.watch.clone(), c.watch_ignore.clone(), c.ignore_dirs.clone(), c.watch_extensions.clone(), c.allowed_crates.clone());
      Ok(ResolvedPluginBuild {
        id,
        explicit_id,
        project_root: canon_base.clone(),
        source_dir,
        toolchain: tc,
        world,
        sign_key_path,
        watch,
        watch_ignore,
        ignore_dirs,
        watch_extensions,
        output_path,
        artifact_path,
        allowed_crates,
        command_steps: steps,
        uses_default_cargo: def_cargo,
        uses_preset_build: preset,
        target: target.to_owned(),
        release: opts.release,
      })
    })
    .collect()
}
type ResolvedBuildStep = (PathBuf, String, Vec<String>);
type PreparedBuildPlan = (Option<PathBuf>, Option<String>, Vec<ResolvedBuildStep>);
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
#[doc(hidden)]
pub fn format_build_summary_lines(sum: &BuildSummary, quiet: bool, color_stdout: bool, color_stderr: bool) -> (Vec<String>, Vec<String>) {
  let (mut stdout_lines, mut stderr_lines) = (Vec::new(), Vec::new());
  sum.outcomes.iter().for_each(|o| match o {
    PluginBuildOutcome::Success(s) if !quiet => stdout_lines.push(format!(
      "{} {} -> {} ({} bytes, {}ms{})",
      if color_stdout { "\x1b[32mBuilt\x1b[0m" } else { "Built" },
      s.id,
      s.output_path.display(),
      s.bytes,
      s.duration_ms,
      if s.signed { ", signed" } else { "" }
    )),
    PluginBuildOutcome::Success(_) => {}
    PluginBuildOutcome::Failed { id, error } => {
      stderr_lines.push(format!("{} {error}", if color_stderr { format!("\x1b[1;31mFailed to build {id}:\x1b[0m") } else { format!("Failed to build {id}:") }))
    }
  });
  (stdout_lines, stderr_lines)
}
pub async fn run_build(opts: &BuildOptions, exec: BuildExec<'_>, shutdown: impl std::future::Future<Output = ()>) -> BuildResult<i32> {
  #[cfg(not(feature = "json"))]
  let false = opts.json else { return Err(bmsg("`cordis build --json` requires the `json` feature")) };
  let base_process_env = resolve_base_process_env(exec.process_env, exec.cli_env);
  let mut current_env = if let Some(e) = exec.cli_env { e.clone() } else { load_env_async(&opts.path, &opts.env, Some(&base_process_env)).await? };
  let (env_prefix, config_overrides, output) = (opts.env.env_prefix.as_deref(), opts.config_overrides.as_slice(), exec.output);
  let (mut specs, key) = prepare_filtered_builds_async(&opts.path, &opts.build, &current_env, env_prefix, config_overrides, &opts.plugins).await?;
  let emit = |sum: &BuildSummary| -> BuildResult<()> {
    #[cfg(feature = "json")]
    let false = opts.json else { return (println!("{}", format_build_summary_json(sum)?), Ok(())).1 };
    (print_build_summary_with_output(sum, output), Ok(())).1
  };
  if specs.is_empty() {
    #[cfg(feature = "json")]
    let false = opts.json else { return emit(&BuildSummary::default()).map(|()| 0) };
    return Ok(((!output.quiet).then(|| println!("No plugin builds configured in {}", opts.path)), 0).1);
  }
  let sum = build_all_plugins_with_signing_and_env(&specs, opts.build.jobs, key.clone(), Some(current_env.loaded.env.as_map())).await;
  emit(&sum)?;
  let true = opts.watch else { return Ok(i32::from(!sum.all_succeeded())) };
  let spec = crate::dev::WatchReloadSpec::new(opts.path.clone(), opts.build.clone(), opts.env.clone(), base_process_env, config_overrides.to_vec(), opts.plugins.clone());
  crate::dev::run_build_watch_loop(&mut specs, &mut current_env, spec, DEFAULT_DEV_DEBOUNCE_MS, shutdown, |dirty, env_map| {
    let (key, jobs) = (key.clone(), opts.build.jobs);
    async move { emit(&build_all_plugins_with_signing_and_env(&dirty, jobs, key, Some(&env_map)).await) }
  })
  .await?;
  Ok(0)
}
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
      checks.push(if find_executable(prog, &src, penv).is_some() {
        dcheck(&name, Pass, format!("custom build command ready ({prog})"))
      } else {
        dcheck_with_fix(&name, Fail, format!("missing custom build binary `{prog}` in PATH"), Some(format!("Install `{prog}` or update the `build` command in cordis.yml")), None, false)
      });
      continue;
    }
    let Ok(tc) = resolve_plugin_toolchain(build.toolchain, &src).map_err(|e| checks.push(dcheck(&name, Fail, e.to_string()))) else { continue };
    let req = preset_required_binaries(tc);
    let missing: Vec<&str> = req.iter().filter(|p| find_executable(p, &src, penv).is_none()).map(String::as_str).collect();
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
fn find_executable(prog: &str, source_dir: &Path, penv: &BTreeMap<String, String>) -> Option<PathBuf> {
  let with_exe = |p: PathBuf| -> Option<PathBuf> {
    let false = p.is_file() else { return Some(p) };
    let ext = std::env::consts::EXE_SUFFIX;
    (!ext.is_empty() && !prog.ends_with(ext)).then(|| PathBuf::from(format!("{}{ext}", p.display()))).filter(|q| q.is_file())
  };
  let false = prog.contains(['/', '\\']) else { return with_exe(resolve_relative_path(source_dir, prog)) };
  penv.get("PATH").filter(|s| !s.is_empty()).and_then(|pv| std::env::split_paths(pv).find_map(|d| with_exe(d.join(prog))))
}
const PRESET_BUILD_HOST_ENV_ALLOWLIST: &[&str] = &["PATH", "HOME", "USER", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "TERM", "SYSTEMROOT", "WINDIR", "RUSTUP_HOME", "CARGO_TARGET_DIR"];
const CARGO_METADATA_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CARGO_METADATA_BYTES: usize = MAX_CMD_OUTPUT_BYTES * 4;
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
      for kind in pkg.targets.iter().flat_map(|t| &t.kind) {
        if kind == "custom-build" {
          ensure(allowed, || pol(format!("custom package.build is forbidden in dependency `{pkg_lbl}`")))?;
        } else if kind == "proc-macro" {
          ensure(allowed, || pol(format!("proc-macro crates are forbidden in dependency `{pkg_lbl}`")))?;
        }
      }
    } else {
      for kind in pkg.targets.iter().flat_map(|t| &t.kind) {
        ensure(kind != "custom-build", || pol(format!("custom package.build is forbidden in crate `{pkg_lbl}`")))?;
        ensure(kind != "proc-macro", || pol(format!("proc-macro crates are forbidden in crate `{pkg_lbl}`")))?;
      }
    }
  }
  Ok(())
}
fn validate_rust_plugin_source_with_artifact(dir: &Path, id: &str, allowed_crates: &[AllowedRustCratePolicy]) -> BuildResult<Option<String>> {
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
  let lock_checksums = if allowed_crates.is_empty() { LockChecksums::new() } else { load_cargo_lock_checksums(&ws_root, &pol)? };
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
      for kind in pkg_by_dir.get(&cdir).into_iter().flat_map(|p| &p.targets).flat_map(|t| &t.kind) {
        ensure(kind != "custom-build", || pol(format!("custom package.build is forbidden in {lbl}")))?;
        ensure(kind != "proc-macro", || pol(format!("proc-macro crates are forbidden in {lbl}")))?;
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
    let mut next_local: Vec<PathBuf> = pkg_by_dir.keys().filter(|d| !visited.contains(*d) && d.starts_with(confinement_root)).cloned().collect();
    if !next_local.is_empty() {
      next_local.sort();
      queue.extend(next_local);
      continue;
    }
    let mut next_other: Vec<PathBuf> = pkg_by_dir.keys().filter(|d| !visited.contains(*d)).cloned().collect();
    if !next_other.is_empty() {
      next_other.sort();
      queue.extend(next_other);
      continue;
    }
    break;
  }
  Ok(pkg_by_dir.get(&root).and_then(wasm_filename_from_pkg))
}
async fn build_single_plugin_with_timeout(
  spec: &ResolvedPluginBuild, cli_key: Option<Arc<MlDsa65SecretKey>>, env_map: Option<&BTreeMap<String, String>>, cmd_timeout: Duration, max_output_bytes: usize,
) -> BuildResult<PluginBuildSuccess> {
  let start = Instant::now();
  let (prep_spec, prep_env) = (spec.clone(), env_map.cloned());
  let (cargo_target_root, expected_wasm_name, resolved_steps) = crate::blocking(
    move || -> BuildResult<PreparedBuildPlan> {
      prep_spec.uses_preset_build.then(|| validate_polyglot_plugin_source(&prep_spec, prep_spec.command_steps())).transpose()?;
      let expected_wasm_name = if prep_spec.uses_default_cargo { validate_rust_plugin_source_with_artifact(&prep_spec.source_dir, &prep_spec.id, &prep_spec.allowed_crates)? } else { None };
      non_empty_parent(&prep_spec.output_path).map(|dir| create_dir_all_nofollow(dir, None).map_err(|e| bctx("create output dir", e))).transpose()?;
      let cargo_target_root = prep_spec.uses_default_cargo.then(|| resolve_cargo_target_root(&prep_spec, prep_env.as_ref()));
      let steps = prep_spec.command_steps().iter().filter_map(|s| s.split_first().map(|(p, a)| (PathBuf::from(p), p.clone(), a.to_vec()))).collect();
      Ok((cargo_target_root, expected_wasm_name, steps))
    },
    |e| bctx("build preparation task failed", e),
  )
  .await?;
  for (resolved_prog, prog, args) in resolved_steps {
    let mut cmd = tokio::process::Command::new(&resolved_prog);
    cmd.args(&args).current_dir(&spec.source_dir);
    if spec.uses_preset_build {
      cmd.env_clear().envs(preset_build_host_env());
    } else {
      std::env::vars_os()
        .filter(|(k, _)| k.to_str().is_some_and(|ks| is_dangerous_env_key(ks) && !ks.eq_ignore_ascii_case("PATH") && !ks.eq_ignore_ascii_case("TMPDIR")))
        .for_each(|(k, _)| _ = cmd.env_remove(&k));
      env_map.into_iter().flatten().for_each(|(k, v)| {
        if !is_dangerous_env_key(k) {
          _ = cmd.env(k, v);
        } else if std::env::var_os(k).as_deref() != Some(std::ffi::OsStr::new(v)) {
          eprintln!("cordis warning: build skipping dangerous env key `{k}`");
        }
      });
    }
    cmd.env("CORDIS_WIT_WORLD", &spec.world);
    (spec.uses_default_cargo && prog == "cargo").then(|| cargo_target_root.as_ref().map(|r| cmd.env("CARGO_TARGET_DIR", r)));
    let (status, out_bytes, err_bytes) = run_command_bounded(&mut cmd, &prog, cmd_timeout, max_output_bytes).await?;
    if !status.success() {
      let (e, o) = (String::from_utf8_lossy(&err_bytes), String::from_utf8_lossy(&out_bytes));
      let detail = [e.trim(), o.trim()].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join("\n");
      return Err(bmsg(format!("plugin {:?} failed (`{prog}`): {}", spec.id, if detail.is_empty() { status.to_string() } else { detail })));
    }
  }
  let post_spec = spec.clone();
  let (byte_len, signed) = crate::blocking(
    move || -> BuildResult<(usize, bool)> {
      let canon_root = std::fs::canonicalize(&post_spec.project_root).map_err(|e| bctx("canonicalize project root", e))?;
      let confined_output = reconfine_output_path(&canon_root, &post_spec.project_root, &post_spec.output_path, &post_spec.id)?;
      let src = if let Some(art) = post_spec.artifact_path.as_deref() {
        let confined = canonicalize_under_canon_root(&canon_root, art, false).map_err(|e| match e {
          ConfineError::Escapes => BuildError::Policy(PluginPolicyError { path: post_spec.id.clone(), reason: format!("artifact `{}` escapes project root", art.display()) }),
          ConfineError::BaseIo(err) | ConfineError::TargetIo(err) => bctx("read artifact", err),
        })?;
        Some(confined)
      } else if post_spec.uses_default_cargo {
        let dir =
          cargo_target_root.as_deref().ok_or_else(|| bmsg("cargo target root missing for default cargo build"))?.join(&post_spec.target).join(if post_spec.release { "release" } else { "debug" });
        let art = match expected_wasm_name {
          Some(n) => Some(dir.join(&n)).filter(|p| p.is_file()).ok_or_else(|| bmsg(format!("expected .wasm artifact `{n}` for {:?} not found in {}", post_spec.id, dir.display())))?,
          None => std::fs::read_dir(&dir)
            .ok()
            .and_then(|rd| rd.flatten().map(|e| e.path()).find(|p| p.extension().is_some_and(|e| e == "wasm")))
            .ok_or_else(|| bmsg(format!("no .wasm artifact for {:?} in {}", post_spec.id, dir.display())))?,
        };
        Some(art)
      } else {
        None
      };
      let bytes = cordis_fs::read_bounded_bytes(src.as_deref().unwrap_or(&confined_output), MAX_WASM_FILE_BYTES).map_err(|e| bctx(if src.is_some() { "read artifact" } else { "read output" }, e))?;
      if src.is_some() {
        non_empty_parent(&confined_output).map(|dir| create_dir_all_nofollow(dir, None).map_err(|e| bctx("create output dir", e))).transpose()?;
        atomic_write_wasm(&confined_output, &bytes)?
      } else {
        validate_wasm_component_header(Some(&confined_output), &bytes).map_err(bmsg)?
      }
      let sk = post_spec.sign_key_path.as_deref().map(|p| load_secret_key(p).map(Arc::new).map_err(bmsg)).transpose()?.or(cli_key);
      let signed = sk.is_some();
      if let Some(key) = sk {
        let sidecar = load_confined_sidecar_manifest(&confined_output, Some(&canon_root)).map_err(bmsg)?.map(|(_, m)| m);
        let plugin_name = crate::signing::resolve_wasm_plugin_name_with_manifest(&confined_output, None, sidecar.as_ref(), post_spec.explicit_id.as_deref());
        let env = sign_wasm_artifact(&key, &bytes, plugin_name, sidecar.as_ref()).map_err(bmsg)?;
        write_file_atomic(&wasm_signature_sidecar_path(&confined_output), &encode_wasm_envelope(&env).map_err(bmsg)?, "wasm signature").map_err(bmsg)?;
      }
      Ok((bytes.len(), signed))
    },
    |e| bctx("build finalization task failed", e),
  )
  .await?;
  Ok(PluginBuildSuccess { id: spec.id.clone(), output_path: spec.output_path.clone(), bytes: byte_len, duration_ms: start.elapsed().as_millis() as u64, signed })
}
#[cfg(feature = "json")]
fn format_build_summary_json(sum: &BuildSummary) -> BuildResult<String> {
  let outcomes: Vec<_> = sum
    .outcomes
    .iter()
    .map(|o| match o {
      PluginBuildOutcome::Success(s) => {
        serde_json::json!({"status": "success", "id": s.id, "output_path": s.output_path.to_string_lossy(), "bytes": s.bytes, "duration_ms": s.duration_ms, "signed": s.signed})
      }
      PluginBuildOutcome::Failed { id, error } => serde_json::json!({"status": "failed", "id": id, "error": error.to_string()}),
    })
    .collect();
  serde_json::to_string_pretty(&serde_json::json!({"ok": sum.all_succeeded(), "outcomes": outcomes})).map_err(bmsg)
}
pub(crate) fn select_plugin_ids<'a>(specs: &[ResolvedPluginBuild], plugins: &'a [String], config_path: &str) -> BuildResult<HashSet<&'a str>> {
  let available: HashSet<&str> = specs.iter().map(|s| s.id.as_str()).collect();
  let mut selected = HashSet::with_capacity(plugins.len());
  for raw in plugins {
    let id = raw.trim();
    ensure(!(id.is_empty()), || bmsg("`--plugin` filter cannot be empty"))?;
    if !available.contains(id) {
      let mut known: Vec<&str> = available.iter().copied().collect();
      known.sort_unstable();
      return Err(bmsg(format!("unknown plugin `{id}` in `{config_path}` (configured: {})", if known.is_empty() { "<none>".to_owned() } else { known.join(", ") })));
    }
    selected.insert(id);
  }
  Ok(selected)
}
pub(crate) async fn prepare_builds_async(
  path: &str, build_opts: &BuildRunOptions, env: &CliEnvResult, env_prefix: Option<&str>, config_overrides: &[(String, String)],
) -> BuildResult<(Vec<ResolvedPluginBuild>, Option<Arc<MlDsa65SecretKey>>)> {
  let (path, build_opts, env_owned, prefix_owned, overrides_owned) = (path.to_owned(), build_opts.clone(), env.clone(), env_prefix.map(str::to_owned), config_overrides.to_vec());
  crate::blocking(move || prepare_builds(&path, &build_opts, &env_owned, prefix_owned.as_deref(), &overrides_owned), |e| bctx("prepare builds task failed", e)).await
}
pub fn collect_build_trust_keys(cli_key: Option<&MlDsa65SecretKey>, specs: &[ResolvedPluginBuild]) -> BuildResult<Vec<MlDsa65PublicKey>> {
  let (mut keys, mut seen_ids, mut seen_paths) = (Vec::new(), HashSet::<Blake3Hash>::new(), HashSet::<PathBuf>::new());
  let mut push_unique = |pk: MlDsa65PublicKey| _ = seen_ids.insert(pk.key_id()).then(|| keys.push(pk));
  cli_key.into_iter().for_each(|sk| push_unique(sk.public_key()));
  for p in specs.iter().filter_map(|s| s.sign_key_path.as_ref()) {
    let true = seen_paths.insert(p.clone()) else { continue };
    push_unique(load_secret_key(p).map_err(bmsg)?.public_key());
  }
  Ok(keys)
}
async fn prepare_filtered_builds_async(
  path: &str, build_opts: &BuildRunOptions, env: &CliEnvResult, env_prefix: Option<&str>, config_overrides: &[(String, String)], plugins: &[String],
) -> BuildResult<(Vec<ResolvedPluginBuild>, Option<Arc<MlDsa65SecretKey>>)> {
  let (mut specs, key) = prepare_builds_async(path, build_opts, env, env_prefix, config_overrides).await?;
  if !plugins.is_empty() {
    let selected = select_plugin_ids(&specs, plugins, path)?;
    specs.retain(|s| selected.contains(s.id.as_str()));
  }
  Ok((specs, key))
}
pub async fn collect_build_trust_keys_for_options(opts: &BuildOptions, env: &CliEnvResult) -> BuildResult<Vec<MlDsa65PublicKey>> {
  let false = opts.allow_unsigned_wasm else { return Ok(Vec::new()) };
  let (specs, key) = prepare_filtered_builds_async(&opts.path, &opts.build, env, opts.env.env_prefix.as_deref(), &opts.config_overrides, &opts.plugins).await?;
  crate::blocking(move || collect_build_trust_keys(key.as_deref(), &specs), |e| bctx("collect build signing public keys task failed", e)).await
}
pub(crate) fn check_unselected_signed(specs: &[ResolvedPluginBuild], selected: &HashSet<&str>, cfg: &WorkerConfig) -> BuildResult<()> {
  let unselected: Vec<_> = specs.iter().filter(|s| !selected.contains(s.id.as_str()) && s.output_path.is_file()).collect();
  let false = unselected.is_empty() else { return Ok(()) };
  let base_dir = cfg.base_url.as_ref().map_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")), PathBuf::from);
  let cfg_dir = parent_dir_or_dot(Path::new(&cfg.path));
  let store = (!cfg.trust_keys.is_empty()).then(|| load_trust_store_from_paths_with_fallback(&cfg.trust_keys, Some(&base_dir), Some(cfg_dir)).map_err(bmsg)).transpose()?;
  let unsigned: Vec<&str> = unselected
    .iter()
    .filter(|u| {
      !store.as_ref().is_some_and(|st| {
        let (base, target) = crate::wasm_host::confine_sidecar_target(&u.output_path, Some(cfg_dir), false).unwrap_or((None, u.output_path.as_path()));
        let base_ref = base.as_deref().unwrap_or(cfg_dir);
        let Ok(verified) = cordis_package_wasm::verify_confined_wasm_artifact(target, Some(base_ref), st, None, MAX_WASM_FILE_BYTES, crate::MAX_SIGNATURE_FILE_BYTES, crate::MAX_MANIFEST_FILE_BYTES)
        else {
          return false;
        };
        let expected_name = crate::signing::resolve_wasm_plugin_name_with_manifest(&u.output_path, None, verified.manifest.as_ref(), u.explicit_id.as_deref());
        expected_name.as_deref().is_none_or(|exp| verified.envelope.body.plugin_name.as_deref() == Some(exp))
      })
    })
    .map(|u| u.id.as_str())
    .collect();
  ensure(unsigned.is_empty(), || {
    bmsg(format!(
      "unselected plugin(s) [{}] are excluded by `--plugin` and lack a valid ML-DSA-65 signature under configured `--trust-key`s; \
       remove `--plugin`, sign them with `cordis sign-wasm` and pass `--trust-key`, or pass `--allow-unsigned-wasm`",
      unsigned.join(", ")
    ))
  })
}
