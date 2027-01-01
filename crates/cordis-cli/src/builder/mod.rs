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
use cordis_package_wasm::{
  AttestationValue, DEFAULT_SLSA_BUILD_TYPE, DEFAULT_SLSA_BUILDER_ID, encode_wasm_envelope, sign_wasm_artifact, sign_wasm_slsa_provenance, validate_wasm_component_header,
  wasm_provenance_sidecar_path, wasm_signature_sidecar_path,
};
use cordis_spec::value::ConfigValue;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::{io::AsyncReadExt, sync::Semaphore};
pub(crate) type BuildResult<T> = Result<T, BuildError>;
pub(crate) type SignKeyCache = HashMap<PathBuf, Arc<MlDsa65SecretKey>>;
pub const DEFAULT_BUILD_CMD_TIMEOUT: Duration = Duration::from_secs(600);
async fn read_stream_bounded<R: tokio::io::AsyncRead + Unpin>(mut reader: R, max_bytes: usize) -> std::io::Result<Vec<u8>> {
  let mut out = Vec::new();
  tokio::io::copy(&mut (&mut reader).take(max_bytes as u64), &mut out).await?;
  tokio::io::copy(&mut reader, &mut tokio::io::sink()).await?;
  Ok(out)
}
pub fn resolve_plugin_toolchain(cfg: Option<PluginToolchain>, dir: &Path) -> BuildResult<PluginToolchain> {
  match cfg {
    Some(PluginToolchain::Auto) | None => detect_plugin_toolchain(dir).ok_or_else(|| {
      bmsg(format!(
        "unable to auto-detect plugin toolchain in `{}`; specify `toolchain: rust` (or `c`, `cpp`, `go`, `js`, `ts`, `python`) or configure an explicit `build: [...]` command in cordis.yml",
        dir.display()
      ))
    }),
    Some(tc) => Ok(tc),
  }
}
fn wit_world_for_codegen(world: &str) -> &str {
  match world {
    "wasi-http" => "proxy",
    "wasi-cloud" => "wasi-cloud-plugin",
    "wasi-messaging-handler" => "wasi-messaging-handler",
    _ => "plugin",
  }
}
fn preset_build_steps_for_spec(tc: PluginToolchain, target: &str, release: bool, world: &str, output: &str, wit_dir: &str) -> Vec<Vec<String>> {
  let wit_world = wit_world_for_codegen(world);
  let wit_stem = wit_world.replace('-', "_");
  let opt_flag = if release { "-O2" } else { "-O0" };
  match tc {
    PluginToolchain::Auto | PluginToolchain::Rust => {
      let mut step = vec!["cargo".into(), "build".into(), "--frozen".into(), "--offline".into(), "--target".into(), target.into()];
      release.then(|| step.push("--release".into()));
      vec![step]
    }
    PluginToolchain::C => vec![
      vec!["wit-bindgen".into(), "c".into(), wit_dir.into(), "--world".into(), wit_world.into(), "--out-dir".into(), "gen".into()],
      vec![
        "clang".into(),
        format!("--target={target}"),
        opt_flag.into(),
        "-mexec-model=reactor".into(),
        "-Igen".into(),
        "src/plugin.c".into(),
        format!("gen/{wit_stem}.c"),
        format!("gen/{wit_stem}_component_type.o"),
        "-o".into(),
        output.into(),
      ],
    ],
    PluginToolchain::Cpp => vec![
      vec!["wit-bindgen".into(), "c".into(), wit_dir.into(), "--world".into(), wit_world.into(), "--out-dir".into(), "gen".into()],
      vec!["clang".into(), format!("--target={target}"), opt_flag.into(), "-c".into(), "-Igen".into(), format!("gen/{wit_stem}.c"), "-o".into(), "gen/plugin_wit.o".into()],
      vec![
        "clang++".into(),
        format!("--target={target}"),
        "-std=c++20".into(),
        opt_flag.into(),
        "-fno-exceptions".into(),
        "-mexec-model=reactor".into(),
        "-Igen".into(),
        "src/plugin.cpp".into(),
        "gen/plugin_wit.o".into(),
        format!("gen/{wit_stem}_component_type.o"),
        "-o".into(),
        output.into(),
      ],
    ],
    PluginToolchain::Go => {
      let tinygo_target = target.strip_prefix("wasm32-").unwrap_or(target);
      vec![
        vec!["wit-bindgen-go".into(), "generate".into(), "--world".into(), wit_world.into(), "--out".into(), "internal/gen".into(), wit_dir.into()],
        vec![
          "tinygo".into(),
          "build".into(),
          format!("-target={tinygo_target}"),
          "--wit-package".into(),
          wit_dir.into(),
          "--wit-world".into(),
          wit_world.into(),
          if release { "-opt=2".into() } else { "-opt=1".into() },
          "-o".into(),
          output.into(),
          ".".into(),
        ],
      ]
    }
    PluginToolchain::Js => vec![vec!["jco".into(), "componentize".into(), "src/plugin.js".into(), "--wit".into(), wit_dir.into(), "--world-name".into(), wit_world.into(), "-o".into(), output.into()]],
    PluginToolchain::Ts => {
      vec![vec!["tsc".into()], vec!["jco".into(), "componentize".into(), "dist/plugin.js".into(), "--wit".into(), wit_dir.into(), "--world-name".into(), wit_world.into(), "-o".into(), output.into()]]
    }
    PluginToolchain::Python => vec![
      vec!["componentize-py".into(), "-d".into(), wit_dir.into(), "-w".into(), wit_world.into(), "bindings".into(), ".".into()],
      vec!["componentize-py".into(), "-d".into(), wit_dir.into(), "-w".into(), wit_world.into(), "componentize".into(), "app".into(), "-o".into(), output.into()],
    ],
  }
}
pub fn preset_build_steps(tc: PluginToolchain, target: &str, release: bool) -> Vec<Vec<String>> {
  preset_build_steps_for_spec(tc, target, release, DEFAULT_WIT_WORLD, "build/plugin.wasm", "wit")
}
pub fn preset_required_binaries(tc: PluginToolchain) -> Vec<String> {
  let mut bins = Vec::new();
  preset_build_steps(tc, DEFAULT_WASM_BUILD_TARGET, false).into_iter().filter_map(|s| s.into_iter().next()).for_each(|p| _ = (!bins.contains(&p)).then(|| bins.push(p)));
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
  let joined = raw.map_or_else(|| spec.source_dir.join("target"), |p| resolve_relative_path(&spec.source_dir, p));
  canonicalize_best_effort(&joined).unwrap_or(joined)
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
pub fn parse_cargo_metadata_json(bytes: &[u8]) -> Result<CargoMetadata, String> {
  ensure(bytes.len() <= MAX_CARGO_METADATA_BYTES, || format!("cargo metadata output exceeds maximum allowed size of {MAX_CARGO_METADATA_BYTES} bytes"))?;
  std::str::from_utf8(bytes).map_err(|e| format!("parse cargo metadata JSON: {e}"))?;
  let meta: CargoMetadata = serde_json::from_slice(bytes).map_err(|e| format!("parse cargo metadata JSON: {e}"))?;
  ensure(!meta.workspace_root.is_empty(), || "cargo metadata missing workspace_root".to_owned())?;
  Ok(meta)
}
fn manifest_defines_workspace(dir: &Path) -> bool {
  let path = dir.join("Cargo.toml");
  path.is_file() && cordis_fs::read_bounded_string_nofollow(&path, MAX_CONFIG_FILE_BYTES).ok().and_then(|s| toml::from_str::<toml::Value>(&s).ok()).and_then(|v| v.get("workspace").cloned()).is_some()
}
fn has_cargo_lock_for_dir(dir: &Path) -> bool {
  let start = canonicalize_best_effort(dir).unwrap_or_else(|| dir.to_path_buf());
  let home = std::env::var_os("HOME").and_then(|h| std::fs::canonicalize(h).ok());
  for anc in start.ancestors().take_while(|a| home.as_deref() != Some(*a)) {
    if anc.join("Cargo.lock").is_file() {
      return true;
    }
    if manifest_defines_workspace(anc) {
      return false;
    }
  }
  false
}
fn run_cargo_metadata(manifest_path: &Path) -> Result<CargoMetadata, String> {
  let cargo = std::env::var_os("CARGO").filter(|v| !v.is_empty()).unwrap_or_else(|| "cargo".into());
  let mut cmd = std::process::Command::new(cargo);
  let locked = manifest_path.parent().is_some_and(has_cargo_lock_for_dir);
  cmd.env_clear().envs(preset_build_host_env()).arg("metadata");
  if locked {
    cmd.args(["--frozen", "--offline"]);
  }
  cmd.args(["--format-version", "1", "--manifest-path"]).arg(manifest_path);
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
use crate::canonical_key_path;
#[doc(hidden)]
pub fn predecrypt_signing_keys(cli_key_path: Option<&Path>, cli_key: Option<Arc<MlDsa65SecretKey>>, specs: &[ResolvedPluginBuild]) -> BuildResult<SignKeyCache> {
  let mut cache = SignKeyCache::new();
  if let (Some(p), Some(k)) = (cli_key_path, cli_key) {
    cache.insert(canonical_key_path(p), k);
  }
  for p in specs.iter().filter_map(|s| s.sign_key_path.as_deref()) {
    if let std::collections::hash_map::Entry::Vacant(e) = cache.entry(canonical_key_path(p)) {
      e.insert(Arc::new(load_secret_key(p).map_err(bmsg)?));
    }
  }
  Ok(cache)
}
fn resolve_specs_sync(path: &str, opts: &BuildRunOptions, env: &CliEnvResult, env_prefix: Option<&str>, config_overrides: &[(String, String)]) -> BuildResult<Vec<ResolvedPluginBuild>> {
  let p = Path::new(path);
  let resolved = resolve_config_sync(p, env, env_prefix, config_overrides).map_err(bmsg)?;
  resolve_plugin_builds(parent_dir_or_dot(p), &extract_plugin_builds(&resolved.value)?, opts)
}
fn prepare_signing_keys_for_specs(opts: &BuildRunOptions, specs: &[ResolvedPluginBuild]) -> BuildResult<(Option<Arc<MlDsa65SecretKey>>, SignKeyCache)> {
  let cli_key_path = opts.sign_key.as_deref().map(resolve_cli_sign_key_path);
  let cli_key = cli_key_path.as_deref().map(|p| load_secret_key(p).map(Arc::new)).transpose().map_err(bmsg)?;
  let cache = predecrypt_signing_keys(cli_key_path.as_deref(), cli_key.clone(), specs)?;
  Ok((cli_key, cache))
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
struct CommandRestoreGuard<'a> {
  target: &'a mut std::process::Command,
  tokio_cmd: Option<tokio::process::Command>,
}
impl Drop for CommandRestoreGuard<'_> {
  fn drop(&mut self) {
    if let Some(tc) = self.tokio_cmd.take() {
      *self.target = tc.into_std();
    }
  }
}
#[doc(hidden)]
pub fn run_command_bounded_sync(cmd: &mut std::process::Command, prog: &str, timeout: Duration, max_output_bytes: usize) -> BuildResult<(std::process::ExitStatus, Vec<u8>, Vec<u8>)> {
  let owned = std::mem::replace(cmd, std::process::Command::new(""));
  let mut guard = CommandRestoreGuard { target: cmd, tokio_cmd: Some(tokio::process::Command::from(owned)) };
  let tokio_cmd = guard.tokio_cmd.as_mut().ok_or_else(|| cmd_err("spawn", prog, "missing command handle"))?;
  let run_fresh_rt = |cmd: &mut tokio::process::Command| -> BuildResult<_> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| cmd_err("spawn", prog, e))?;
    rt.block_on(run_command_bounded(cmd, prog, timeout, max_output_bytes))
  };
  match tokio::runtime::Handle::try_current() {
    Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
      tokio::task::block_in_place(|| handle.block_on(run_command_bounded(tokio_cmd, prog, timeout, max_output_bytes)))
    }
    Ok(_) => std::thread::scope(|s| s.spawn(|| run_fresh_rt(tokio_cmd)).join().map_err(|_| cmd_err("run", prog, "command runner thread panicked"))?),
    Err(_) => run_fresh_rt(tokio_cmd),
  }
}
pub async fn run_command_bounded(cmd: &mut tokio::process::Command, prog: &str, timeout: Duration, max_output_bytes: usize) -> BuildResult<(std::process::ExitStatus, Vec<u8>, Vec<u8>)> {
  cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
  let mut child = cmd.spawn().map_err(|e| cmd_err("spawn", prog, e))?;
  let (stdout, stderr) = (take_pipe(child.stdout.take(), prog, "stdout")?, take_pipe(child.stderr.take(), prog, "stderr")?);
  let fut = async {
    let (out_res, err_res, wait_res) = tokio::join!(read_stream_bounded(stdout, max_output_bytes), read_stream_bounded(stderr, max_output_bytes), child.wait());
    Ok::<_, std::io::Error>((wait_res?, out_res?, err_res?))
  };
  if tokio::time::Instant::now().checked_add(timeout).is_some() {
    match tokio::time::timeout(timeout, fut).await {
      Ok(inner) => inner.map_err(|e| cmd_err("run", prog, e)),
      Err(_) => (_ = (child.kill().await, child.wait().await), Err(cmd_timeout_err(prog, timeout))).1,
    }
  } else {
    fut.await.map_err(|e| cmd_err("run", prog, e))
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
  pub wit_dir: PathBuf,
  pub wit_dir_arg: String,
  pub has_explicit_wit_dir: bool,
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
  pub emit_provenance: bool,
  pub builder_id: Option<String>,
  pub build_type: Option<String>,
}
#[derive(Debug, Clone)]
pub struct PluginBuildSuccess {
  pub id: String,
  pub output_path: PathBuf,
  pub bytes: usize,
  pub duration_ms: u64,
  pub signed: bool,
  pub provenance_path: Option<PathBuf>,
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
  pub ready: Option<tokio::sync::oneshot::Sender<()>>,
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
  if dir.join("Cargo.toml").is_file() {
    Some(PluginToolchain::Rust)
  } else if dir.join("go.mod").is_file() {
    Some(PluginToolchain::Go)
  } else if dir.join("pyproject.toml").is_file() || dir.join("app.py").is_file() {
    Some(PluginToolchain::Python)
  } else if dir.join("tsconfig.json").is_file() {
    Some(PluginToolchain::Ts)
  } else if dir.join("package.json").is_file() {
    Some(PluginToolchain::Js)
  } else if ["src/plugin.cpp", "src/plugin.cc", "src/plugin.cxx", "plugin.cpp"].iter().any(|p| dir.join(p).is_file()) {
    Some(PluginToolchain::Cpp)
  } else if ["src/plugin.c", "plugin.c", "Makefile"].iter().any(|p| dir.join(p).is_file()) {
    Some(PluginToolchain::C)
  } else {
    None
  }
}
pub fn validate_rust_plugin_source(dir: &Path, id: &str) -> BuildResult<()> {
  validate_rust_plugin_source_with_policy(dir, id, &[])
}
pub fn validate_rust_plugin_source_with_policy(dir: &Path, id: &str, allowed_crates: &[AllowedRustCratePolicy]) -> BuildResult<()> {
  validate_rust_plugin_source_with_artifact(dir, id, allowed_crates).map(|_| ())
}
pub fn is_allowed_preset_compiler(program: &str) -> bool {
  matches!(program, "cargo" | "clang" | "clang++" | "wit-bindgen" | "tinygo" | "wit-bindgen-go" | "jco" | "tsc" | "componentize-py")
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
  rel_path: &str, tc: PluginToolchain, watch_matcher: Option<&GlobMatcher>, extra_ext: &[String], extra_ignore: &HashSet<String>, ignore_matcher: Option<&GlobMatcher>,
) -> bool {
  let Some(t) = allowed_watch_rel(rel_path, extra_ignore, ignore_matcher) else { return false };
  let p = Path::new(&t);
  let has_extra_ext = || p.extension().and_then(|e| e.to_str()).is_some_and(|ext| extra_ext.iter().any(|e| e.trim().trim_start_matches('.').eq_ignore_ascii_case(ext)));
  if let Some(wm) = watch_matcher {
    return wm.is_match(&t) || has_extra_ext();
  }
  let name = p.file_name().and_then(|n| n.to_str());
  let ext = p.extension().and_then(|e| e.to_str());
  match tc {
    PluginToolchain::Rust => {
      name.is_some_and(|n| matches!(n, "Cargo.toml" | "Cargo.lock" | "build.rs")) || ext.is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "rs" | "toml" | "wit")) || has_extra_ext()
    }
    PluginToolchain::C => name.is_some_and(|n| matches!(n, "Makefile" | "CMakeLists.txt")) || ext.is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "c" | "h" | "wit")) || has_extra_ext(),
    PluginToolchain::Cpp => {
      name.is_some_and(|n| matches!(n, "Makefile" | "CMakeLists.txt"))
        || ext.is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "cpp" | "cc" | "cxx" | "c" | "hpp" | "hh" | "h" | "wit"))
        || has_extra_ext()
    }
    PluginToolchain::Go => name.is_some_and(|n| matches!(n, "go.mod" | "go.sum")) || ext.is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "go" | "wit")) || has_extra_ext(),
    PluginToolchain::Js => name.is_some_and(|n| n == "package.json") || ext.is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "js" | "mjs" | "cjs" | "jsx" | "wit")) || has_extra_ext(),
    PluginToolchain::Ts => {
      name.is_some_and(|n| matches!(n, "package.json" | "tsconfig.json"))
        || ext.is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "ts" | "mts" | "cts" | "tsx" | "js" | "mjs" | "cjs" | "wit"))
        || has_extra_ext()
    }
    PluginToolchain::Python => {
      name.is_some_and(|n| matches!(n, "pyproject.toml" | "requirements.txt")) || ext.is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "py" | "wit")) || has_extra_ext()
    }
    PluginToolchain::Auto => {
      name.is_some_and(|n| {
        matches!(
          n,
          "Cargo.toml" | "Cargo.lock" | "go.mod" | "go.sum" | "pyproject.toml" | "requirements.txt" | "package.json" | "tsconfig.json" | "build.zig" | "build.zig.zon" | "Makefile" | "CMakeLists.txt"
        )
      }) || ext.is_some_and(|e| {
        matches!(
          e.to_ascii_lowercase().as_str(),
          "go" | "c" | "cc" | "cpp" | "cxx" | "h" | "hpp" | "hh" | "py" | "js" | "mjs" | "cjs" | "ts" | "mts" | "cts" | "jsx" | "tsx" | "zig" | "rs" | "wit" | "toml" | "sh"
        )
      }) || has_extra_ext()
    }
  }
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
pub(super) const MISSING_PROVENANCE_KEY_ERR: &str = "`--provenance` requires a signing key (`--sign-key <path>` or plugin `sign_key` in cordis.yml)";
const MAX_WIT_WALK_DEPTH: usize = 16;
const MAX_WIT_WALK_ENTRIES: usize = 1024;
fn validate_wit_tree_recursive(confine_root: &Path, start_dir: &Path, display_prefix: &str, scope: &str, pol: &impl Fn(String) -> BuildError) -> BuildResult<()> {
  let mut queue = std::collections::VecDeque::new();
  let mut visited_dirs = HashSet::new();
  visited_dirs.insert(start_dir.to_path_buf());
  queue.push_back((start_dir.to_path_buf(), String::new(), 0usize));
  let mut entries_seen = 0usize;
  while let Some((cur_dir, rel_prefix, depth)) = queue.pop_front() {
    let rd = std::fs::read_dir(&cur_dir).map_err(|e| pol(format!("WIT directory `{display_prefix}` unreadable: {e}")))?;
    for entry in rd {
      entries_seen += 1;
      if entries_seen > MAX_WIT_WALK_ENTRIES {
        return Err(pol(format!("WIT directory `{display_prefix}` exceeds maximum entry limit ({MAX_WIT_WALK_ENTRIES})")));
      }
      let entry = entry.map_err(|e| pol(format!("WIT directory `{display_prefix}` entry unreadable: {e}")))?;
      let cand = entry.path();
      let name = entry.file_name();
      let name_s = name.to_string_lossy();
      let entry_rel = if rel_prefix.is_empty() { name_s.into_owned() } else { format!("{rel_prefix}/{name_s}") };
      let lbl = format!("WIT path `{display_prefix}/{entry_rel}`");
      let canon = canonicalize_under_canon_root(confine_root, &cand, true).map_err(|e| map_confine(e, &lbl, scope, pol))?;
      if canon.is_dir() {
        if depth + 1 > MAX_WIT_WALK_DEPTH {
          return Err(pol(format!("WIT directory `{display_prefix}` exceeds maximum nesting depth ({MAX_WIT_WALK_DEPTH})")));
        }
        if visited_dirs.insert(canon.clone()) {
          queue.push_back((canon, entry_rel, depth + 1));
        }
      }
    }
  }
  Ok(())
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
  if spec.has_explicit_wit_dir {
    let lbl = format!("WIT path `{}`", spec.wit_dir_arg);
    let project_canon = std::fs::canonicalize(&spec.project_root).map_err(|e| pol(format!("cannot canonicalize project root: {e}")))?;
    let wit_canon = canonicalize_under_canon_root(&project_canon, &spec.wit_dir, true).map_err(|e| map_confine(e, &lbl, "project root", &pol))?;
    let valid_target = wit_canon.is_dir() || (wit_canon.is_file() && wit_canon.extension().is_some_and(|e| e.eq_ignore_ascii_case("wit")));
    ensure(valid_target, || pol(format!("{lbl} must be an existing directory or .wit file")))?;
    if wit_canon.is_dir() {
      validate_wit_tree_recursive(&wit_canon, &wit_canon, &spec.wit_dir_arg, "configured WIT directory root", &pol)?;
    }
  } else {
    let top_wit = spec.source_dir.join("cordis-plugin.wit");
    if std::fs::symlink_metadata(&top_wit).is_ok() {
      canonicalize_under_canon_root(&root, &top_wit, true).map_err(|e| map_confine(e, "WIT path `cordis-plugin.wit`", "plugin source directory", &pol))?;
    }
    let default_wit = spec.source_dir.join("wit");
    if std::fs::symlink_metadata(&default_wit).is_ok() {
      let wit_canon = canonicalize_under_canon_root(&root, &default_wit, true).map_err(|e| map_confine(e, "WIT path `wit`", "plugin source directory", &pol))?;
      if wit_canon.is_dir() {
        validate_wit_tree_recursive(&root, &wit_canon, "wit", "plugin source directory", &pol)?;
      }
    }
  }
  for prog in steps.iter().filter_map(|s| s.first()).filter(|p| matches!(p.as_str(), "jco" | "tsc")) {
    for suffix in NODE_BIN_SUFFIXES {
      let name = append_bin_suffix(prog, suffix);
      let cand = spec.source_dir.join("node_modules").join(".bin").join(name.as_ref());
      if std::fs::symlink_metadata(&cand).is_ok() {
        canonicalize_under_canon_root(&root, &cand, false).map_err(|e| map_confine(e, &format!("local toolchain binary `node_modules/.bin/{name}`"), "plugin source directory", &pol))?;
      }
    }
  }
  Ok(())
}
fn confine_rel_path(canon_base: &Path, rel_raw: &Path, display: &dyn fmt::Display, label: &str, err_path: &str) -> BuildResult<PathBuf> {
  let pol = |reason: String| BuildError::Policy(PluginPolicyError { path: err_path.to_owned(), reason });
  let rel = normalize_confined_rel_path(rel_raw).filter(|p| !p.as_os_str().is_empty()).ok_or_else(|| pol(format!("{label} `{display}` escapes project root")))?;
  let mut cur = canon_base.to_path_buf();
  for comp in rel.components() {
    cur.push(comp);
    if std::fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink()) {
      return Err(pol(format!("{label} `{display}` contains forbidden symlink component")));
    }
  }
  canonicalize_best_effort(&canon_base.join(&rel)).filter(|p| p.starts_with(canon_base) && p != canon_base).ok_or_else(|| pol(format!("{label} `{display}` escapes project root")))
}
fn reconfine_output_path(canon_root: &Path, project_root: &Path, output_path: &Path, id: &str) -> BuildResult<PathBuf> {
  let rel_raw = if output_path.is_absolute() {
    output_path
      .strip_prefix(canon_root)
      .or_else(|_| output_path.strip_prefix(project_root))
      .map_err(|_| BuildError::Policy(PluginPolicyError { path: id.to_owned(), reason: format!("output `{}` escapes project root", output_path.display()) }))?
  } else {
    output_path
  };
  confine_rel_path(canon_root, rel_raw, &output_path.display(), "output", id)
}
fn confine_build_wasm_path(canon_base: &Path, raw: &str, label: &str, id: &str) -> BuildResult<PathBuf> {
  confine_rel_path(canon_base, Path::new(raw.trim()), &raw, label, &format!("{id} ({raw})"))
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
      let (wit_dir, wit_dir_arg, has_explicit_wit_dir) = match c.wit_dir.as_deref().map(str::trim) {
        Some(raw) => {
          let src_rel = canonicalize_best_effort(&source_dir)
            .and_then(|cs| cs.strip_prefix(&canon_base).ok().map(Path::to_path_buf))
            .or_else(|| source_dir.strip_prefix(&canon_base).ok().map(Path::to_path_buf))
            .or_else(|| source_dir.strip_prefix(base).ok().map(Path::to_path_buf))
            .ok_or_else(|| BuildError::Policy(PluginPolicyError { path: format!("{id} ({raw})"), reason: format!("wit_dir `{raw}` escapes project root") }))?;
          let confined = confine_rel_path(&canon_base, &src_rel.join(raw), &raw, "wit_dir", &format!("{id} ({raw})"))?;
          (confined, raw.replace('\\', "/"), true)
        }
        None => (source_dir.join("wit"), "wit".to_owned(), false),
      };
      let (tc, steps, def_cargo, preset) = if c.build.is_empty() {
        let tc = resolve_plugin_toolchain(c.toolchain, &source_dir)?;
        let canon_src = canonicalize_best_effort(&source_dir).unwrap_or_else(|| source_dir.clone());
        let output_arg = output_path.strip_prefix(&canon_src).map_or_else(|_| output_path.to_string_lossy().into_owned(), |p| p.to_string_lossy().replace('\\', "/"));
        let mut st = preset_build_steps_for_spec(tc, target, opts.release, &world, &output_arg, &wit_dir_arg);
        if matches!(tc, PluginToolchain::Auto | PluginToolchain::Rust) && !has_cargo_lock_for_dir(&source_dir) {
          for step in &mut st {
            step.retain(|a| a != "--frozen" && a != "--offline");
          }
        }
        (tc, st, matches!(tc, PluginToolchain::Auto | PluginToolchain::Rust), true)
      } else {
        let tc = match c.toolchain {
          Some(PluginToolchain::Auto) | None => detect_plugin_toolchain(&source_dir).unwrap_or(PluginToolchain::Auto),
          Some(tc) => tc,
        };
        (tc, vec![c.build.clone()], false, false)
      };
      let sign_key_path = c.sign_key.as_deref().map(join).or_else(|| opts.sign_key.as_deref().map(resolve_cli_sign_key_path));
      if opts.provenance && sign_key_path.is_none() {
        return Err(bmsg(MISSING_PROVENANCE_KEY_ERR));
      }
      let (watch, watch_ignore, ignore_dirs, watch_extensions, allowed_crates) = (c.watch.clone(), c.watch_ignore.clone(), c.ignore_dirs.clone(), c.watch_extensions.clone(), c.allowed_crates.clone());
      Ok(ResolvedPluginBuild {
        id,
        explicit_id,
        project_root: canon_base.clone(),
        source_dir,
        toolchain: tc,
        world,
        wit_dir,
        wit_dir_arg,
        has_explicit_wit_dir,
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
        emit_provenance: opts.provenance,
        builder_id: opts.builder_id.clone(),
        build_type: opts.build_type.clone(),
      })
    })
    .collect()
}
type ResolvedBuildStep = (PathBuf, String, Vec<String>);
type PreparedBuildPlan = (Option<PathBuf>, Option<String>, Vec<ResolvedBuildStep>);
pub async fn build_all_plugins_with_signing_and_env(
  specs: &[ResolvedPluginBuild], jobs: Option<usize>, cli_key: Option<Arc<MlDsa65SecretKey>>, env_map: Option<&BTreeMap<String, String>>,
) -> BuildSummary {
  build_all_plugins_with_key_cache(specs, jobs, cli_key, None, env_map).await
}
pub(crate) async fn build_all_plugins_with_key_cache(
  specs: &[ResolvedPluginBuild], jobs: Option<usize>, cli_key: Option<Arc<MlDsa65SecretKey>>, preloaded: Option<&SignKeyCache>, env_map: Option<&BTreeMap<String, String>>,
) -> BuildSummary {
  let mut uncached: Vec<(PathBuf, PathBuf)> = Vec::new();
  let mut seen_uncached = HashSet::new();
  for p in specs.iter().filter_map(|s| s.sign_key_path.as_deref()) {
    let canon = canonical_key_path(p);
    if !preloaded.is_some_and(|c| c.contains_key(&canon)) && seen_uncached.insert(canon.clone()) {
      uncached.push((canon, p.to_path_buf()));
    }
  }
  let loaded: HashMap<PathBuf, Result<Arc<MlDsa65SecretKey>, String>> = if uncached.is_empty() {
    HashMap::new()
  } else {
    tokio::task::spawn_blocking(move || {
      let mut out = HashMap::with_capacity(uncached.len());
      for (canon, raw) in uncached {
        out.insert(canon, load_secret_key(&raw).map(Arc::new));
      }
      out
    })
    .await
    .unwrap_or_default()
  };
  type PlannedKey = Result<Option<Arc<MlDsa65SecretKey>>, BuildError>;
  let planned: Vec<(ResolvedPluginBuild, PlannedKey)> = specs
    .iter()
    .cloned()
    .map(|spec| {
      let resolved_key: PlannedKey = match spec.sign_key_path.as_deref() {
        Some(p) => {
          let canon = canonical_key_path(p);
          if let Some(k) = preloaded.and_then(|c| c.get(&canon)) {
            Ok(Some(Arc::clone(k)))
          } else {
            match loaded.get(&canon) {
              Some(Ok(k)) => Ok(Some(Arc::clone(k))),
              Some(Err(e)) => Err(bmsg(e)),
              None => Err(bmsg(format!("failed to load signing key `{}`", p.display()))),
            }
          }
        }
        None => Ok(cli_key.clone()),
      };
      let resolved_key = match resolved_key {
        Ok(None) if spec.emit_provenance => Err(bmsg(MISSING_PROVENANCE_KEY_ERR)),
        other => other,
      };
      (spec, resolved_key)
    })
    .collect();
  if planned.iter().any(|(spec, rk)| spec.emit_provenance && rk.is_err()) {
    let outcomes = planned
      .into_iter()
      .map(|(spec, rk)| {
        let error = match rk {
          Err(e) => e,
          Ok(_) => bmsg("aborted build because another plugin failed provenance signing key preflight"),
        };
        PluginBuildOutcome::Failed { id: spec.id, error }
      })
      .collect();
    return BuildSummary { outcomes };
  }
  let sem = Arc::new(Semaphore::new(jobs.unwrap_or_else(|| std::thread::available_parallelism().map_or(2, std::num::NonZero::get)).max(1)));
  let shared_env = env_map.map(|m| Arc::new(m.clone()));
  let hs: Vec<_> = planned
    .into_iter()
    .map(|(spec, resolved_key)| {
      let (sem, env) = (Arc::clone(&sem), shared_env.clone());
      tokio::spawn(async move {
        let key = match resolved_key {
          Ok(k) => k,
          Err(error) => return PluginBuildOutcome::Failed { id: spec.id, error },
        };
        let Ok(_p) = sem.acquire_owned().await else {
          return PluginBuildOutcome::Failed { id: spec.id, error: bmsg("build semaphore closed") };
        };
        let step_env = if spec.uses_preset_build { None } else { env.as_deref() };
        match exec::build_single_plugin_with_resolved_key(&spec, key, step_env, DEFAULT_BUILD_CMD_TIMEOUT, MAX_CMD_OUTPUT_BYTES).await {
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
pub async fn run_build(opts: &BuildOptions, exec: BuildExec<'_>, shutdown: impl Future<Output = ()>) -> BuildResult<i32> {
  run_build_with_trust_keys(opts, exec, shutdown).await.map(|(code, _)| code)
}
pub async fn run_build_with_trust_keys(opts: &BuildOptions, exec: BuildExec<'_>, shutdown: impl Future<Output = ()>) -> BuildResult<(i32, Vec<MlDsa65PublicKey>)> {
  #[cfg(not(feature = "json"))]
  let false = opts.json else { return Err(bmsg("`cordis build --json` requires the `json` feature")) };
  let base_process_env = resolve_base_process_env(exec.process_env, exec.cli_env);
  let mut current_env = if let Some(e) = exec.cli_env { e.clone() } else { load_env_async(&opts.path, &opts.env, Some(&base_process_env)).await? };
  let (env_prefix, config_overrides, output) = (opts.env.env_prefix.as_deref(), opts.config_overrides.as_slice(), exec.output);
  let (mut specs, key, key_cache) = prepare_filtered_builds_async(&opts.path, &opts.build, &current_env, env_prefix, config_overrides, &opts.plugins, None).await?;
  let key_cache = Arc::new(key_cache);
  let emit = |sum: &BuildSummary| -> BuildResult<()> {
    #[cfg(feature = "json")]
    let false = opts.json else {
      let rendered = if opts.watch { format_build_summary_json_compact(sum)? } else { format_build_summary_json(sum)? };
      return (println!("{rendered}"), Ok(())).1;
    };
    (print_build_summary_with_output(sum, output), Ok(())).1
  };
  if specs.is_empty() {
    #[cfg(feature = "json")]
    let false = opts.json else { return emit(&BuildSummary::default()).map(|()| (0, Vec::new())) };
    return Ok(((!output.quiet).then(|| println!("No plugin builds configured in {}", opts.path)), (0, Vec::new())).1);
  }
  let sum = build_all_plugins_with_key_cache(&specs, opts.build.jobs, key.clone(), Some(&key_cache), Some(current_env.loaded.env.as_map())).await;
  emit(&sum)?;
  let true = opts.watch else {
    let code = i32::from(!sum.all_succeeded());
    let trust_keys = if code == 0 && opts.run && !opts.allow_unsigned_wasm { collect_build_trust_keys_with_cache(key.as_deref(), &specs, Some(&key_cache))? } else { Vec::new() };
    return Ok((code, trust_keys));
  };
  let spec = crate::dev::WatchReloadSpec::new(opts.path.clone(), opts.build.clone(), opts.env.clone(), base_process_env, config_overrides.to_vec(), opts.plugins.clone());
  crate::dev::run_build_watch_loop(&mut specs, &mut current_env, spec, DEFAULT_DEV_DEBOUNCE_MS, exec.ready, shutdown, |dirty, env_map| {
    let (key, cache, jobs) = (key.clone(), Arc::clone(&key_cache), opts.build.jobs);
    async move { emit(&build_all_plugins_with_key_cache(&dirty, jobs, key, Some(&cache), Some(&env_map)).await) }
  })
  .await?;
  Ok((0, Vec::new()))
}

mod exec;
mod validate;
use exec::build_single_plugin_with_timeout;
pub use exec::{collect_build_trust_keys, collect_build_trust_keys_for_options};
pub(crate) use exec::{collect_build_trust_keys_async, collect_build_trust_keys_with_cache, prepare_filtered_builds_async, resolve_filtered_specs_sync};
#[cfg(feature = "json")]
#[doc(hidden)]
pub use exec::{format_build_summary_json, format_build_summary_json_compact};
use validate::{
  CARGO_METADATA_TIMEOUT, MAX_CARGO_METADATA_BYTES, NODE_BIN_SUFFIXES, PRESET_BUILD_HOST_ENV_ALLOWLIST, append_bin_suffix, resolve_preset_executable, validate_rust_plugin_source_with_artifact,
};
pub(crate) use validate::{check_plugin_build_toolchains, install_rust_wasm_target};
