use crate::cli::{BuildOptions, CliOutputOptions, validate_wasm_build_target};
use crate::commands::{CheckStatus, DoctorCheck};
use crate::config::{WorkerConfig, extract_plugin_builds, resolve_config_sync};
use crate::env::{CliEnvResult, EnvLoadOptions, is_dangerous_env_key, load_cli_env_for_config, resolve_base_process_env};
use crate::runtime::{WatchDebouncer, next_debounced_batch};
use crate::signing::{
  BuildRunOptions, PluginBuildConfig, PluginPolicyError, PluginToolchain, load_secret_key, load_trust_store_from_paths_with_fallback, validate_secret_key_permissions, validate_wit_world,
  write_file_atomic,
};
use crate::wasm_host::load_confined_sidecar_manifest;
use crate::{DEFAULT_DEV_DEBOUNCE_MS, DEFAULT_WASM_BUILD_TARGET, DEFAULT_WIT_WORLD, MAX_CMD_OUTPUT_BYTES, MAX_CONFIG_FILE_BYTES, MAX_WASM_FILE_BYTES, ensure, read_bounded_bytes};
use cordis_fs::{ConfineError, GlobMatcher, WatchFilter, canonicalize_under_canon_root, non_empty_parent, parent_dir_or_dot, resolve_relative_path, resolve_relative_path as resolve_rel};
use cordis_integrity::{Blake3Hash, MlDsa65PublicKey, MlDsa65SecretKey};
use cordis_package_wasm::{encode_wasm_envelope, sign_wasm_artifact, validate_wasm_component_header, wasm_signature_sidecar_path};
use cordis_spec::value::ConfigValue;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::sync::Semaphore;

pub(crate) type BuildResult<T> = std::result::Result<T, BuildError>;
pub const DEFAULT_BUILD_CMD_TIMEOUT: Duration = Duration::from_secs(600);
fn read_stream_bounded_sync<R: Read>(mut reader: R, max_bytes: usize) -> std::io::Result<Vec<u8>> {
  let mut out = Vec::new();
  let mut chunk = [0u8; 8192];
  loop {
    let n = reader.read(&mut chunk)?;
    if n == 0 {
      break;
    }
    if out.len() < max_bytes {
      let take = n.min(max_bytes - out.len());
      out.extend_from_slice(&chunk[..take]);
    }
  }
  Ok(out)
}
#[doc(hidden)]
pub fn run_command_bounded_sync(cmd: &mut std::process::Command, prog: &str, timeout: Duration, max_output_bytes: usize) -> BuildResult<(std::process::ExitStatus, Vec<u8>, Vec<u8>)> {
  cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
  let mut child = cmd.spawn().map_err(|e| bmsg(format!("spawn `{prog}`: {e}")))?;
  let stdout = child.stdout.take().ok_or_else(|| bmsg(format!("spawn `{prog}`: missing stdout pipe")))?;
  let stderr = child.stderr.take().ok_or_else(|| bmsg(format!("spawn `{prog}`: missing stderr pipe")))?;
  let out_t = std::thread::spawn(move || read_stream_bounded_sync(stdout, max_output_bytes));
  let err_t = std::thread::spawn(move || read_stream_bounded_sync(stderr, max_output_bytes));
  let deadline = Instant::now() + timeout;
  let status = loop {
    match child.try_wait() {
      Ok(Some(st)) => break st,
      Ok(None) => {
        let now = Instant::now();
        if now >= deadline {
          let _ = child.kill();
          let _ = child.wait();
          let _ = out_t.join();
          let _ = err_t.join();
          return Err(bmsg(format!("command `{prog}` timed out after {}ms", timeout.as_millis())));
        }
        std::thread::sleep(Duration::from_millis(5).min(deadline - now));
      }
      Err(e) => {
        let _ = child.kill();
        let _ = child.wait();
        let _ = out_t.join();
        let _ = err_t.join();
        return Err(bmsg(format!("run `{prog}`: {e}")));
      }
    }
  };
  let out_bytes = out_t.join().map_err(|_| bmsg(format!("run `{prog}`: stdout reader panicked")))?.map_err(|e| bmsg(format!("run `{prog}`: {e}")))?;
  let err_bytes = err_t.join().map_err(|_| bmsg(format!("run `{prog}`: stderr reader panicked")))?.map_err(|e| bmsg(format!("run `{prog}`: {e}")))?;
  Ok((status, out_bytes, err_bytes))
}
pub async fn run_command_bounded(cmd: &mut tokio::process::Command, prog: &str, timeout: Duration, max_output_bytes: usize) -> BuildResult<(std::process::ExitStatus, Vec<u8>, Vec<u8>)> {
  cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
  let mut child = cmd.spawn().map_err(|e| bmsg(format!("spawn `{prog}`: {e}")))?;
  let stdout = child.stdout.take().ok_or_else(|| bmsg(format!("spawn `{prog}`: missing stdout pipe")))?;
  let stderr = child.stderr.take().ok_or_else(|| bmsg(format!("spawn `{prog}`: missing stderr pipe")))?;
  let fut = async {
    let (out_res, err_res, wait_res) = tokio::join!(read_stream_bounded(stdout, max_output_bytes), read_stream_bounded(stderr, max_output_bytes), child.wait());
    Ok::<_, std::io::Error>((wait_res?, out_res?, err_res?))
  };
  match tokio::time::timeout(timeout, fut).await {
    Ok(Ok(triple)) => Ok(triple),
    Ok(Err(e)) => Err(bmsg(format!("run `{prog}`: {e}"))),
    Err(_) => {
      let _ = child.kill().await;
      let _ = child.wait().await;
      Err(bmsg(format!("command `{prog}` timed out after {}ms", timeout.as_millis())))
    }
  }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildError {
  Policy(PluginPolicyError),
  Message(String),
}
impl_err!(BuildError, s => {
  Self::Policy(e) => |f: &mut std::fmt::Formatter<'_>| write!(f, "{e}"),
  Self::Message(m) => |f: &mut std::fmt::Formatter<'_>| f.write_str(m),
});
impl_from_err!(BuildError; PluginPolicyError => Policy);
pub_structs! {
  #[derive(Debug, Clone)]
  pub struct ResolvedPluginBuild {
    id: String, explicit_id: Option<String>, source_dir: PathBuf, toolchain: PluginToolchain, world: String, sign_key_path: Option<PathBuf>,
    watch_ignore: Vec<String>, ignore_dirs: Vec<String>, watch_extensions: Vec<String>, output_path: PathBuf, artifact_path: Option<PathBuf>,
    command_steps: Vec<Vec<String>>, uses_default_cargo: bool, uses_preset_build: bool, target: String, release: bool,
  }
  #[derive(Debug, Clone)] pub struct PluginBuildSuccess { id: String, output_path: PathBuf, bytes: usize, duration_ms: u64, signed: bool }
  #[derive(Debug, Clone, Default)] pub struct BuildSummary { outcomes: Vec<PluginBuildOutcome> }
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
#[derive(Debug, Clone)]
pub enum PluginBuildOutcome {
  Success(PluginBuildSuccess),
  Failed { id: String, error: BuildError },
}
priv_structs! {
  #[derive(serde::Deserialize)] struct CargoMetadata { packages: Vec<CargoMetaPackage>, workspace_root: PathBuf }
  #[derive(serde::Deserialize)] struct CargoMetaPackage { name: String, manifest_path: PathBuf, #[serde(default)] targets: Vec<CargoMetaTarget>, #[serde(default)] dependencies: Vec<CargoMetaDep> }
  #[derive(serde::Deserialize)] struct CargoMetaTarget { name: String, #[serde(default)] kind: Vec<String> }
  #[derive(serde::Deserialize)] struct CargoMetaDep { name: String, path: Option<PathBuf> }
}
pub fn detect_plugin_toolchain(dir: &Path) -> Option<PluginToolchain> {
  dir.join("Cargo.toml").is_file().then_some(PluginToolchain::Rust)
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
      let mut step = vec!["cargo".to_owned(), "build".to_owned(), "--target".to_owned(), target.to_owned()];
      if release {
        step.push("--release".to_owned());
      }
      vec![step]
    }
  }
}
pub fn preset_required_binaries(tc: PluginToolchain) -> Vec<String> {
  let mut bins = Vec::new();
  for p in preset_build_steps(tc, "wasm32-wasip2", false).into_iter().filter_map(|s| s.into_iter().next()) {
    if !bins.contains(&p) {
      bins.push(p);
    }
  }
  bins
}
pub fn matches_source_watch_path_with_filters(rel_path: &str, _tc: PluginToolchain, extra_ext: &[String], extra_ignore: &HashSet<String>, ignore_matcher: Option<&GlobMatcher>) -> bool {
  let Some(t) = allowed_watch_rel(rel_path, extra_ignore, ignore_matcher) else { return false };
  let p = Path::new(&t);
  if p.file_name().and_then(|n| n.to_str()).is_some_and(|n| matches!(n, "Cargo.toml" | "Cargo.lock")) {
    return true;
  }
  let Some(ext) = p.extension().and_then(|e| e.to_str()) else { return false };
  matches!(ext.to_ascii_lowercase().as_str(), "rs" | "toml" | "wit") || extra_ext.iter().any(|e| e.trim().trim_start_matches('.').eq_ignore_ascii_case(ext))
}
/// Fail-closed pre-build gate for Rust plugin sources powered by `cargo metadata --no-deps`,
/// enforcing `.cargo/config`, `build.rs`, `proc-macro`, symlink, and path-traversal containment.
pub fn validate_rust_plugin_source(dir: &Path, id: &str) -> BuildResult<()> {
  validate_rust_plugin_source_with_artifact(dir, id).map(|_| ())
}
pub fn is_allowed_preset_compiler(program: &str) -> bool {
  matches!(program, "cargo")
}
pub fn validate_polyglot_plugin_source(spec: &ResolvedPluginBuild, steps: &[Vec<String>]) -> BuildResult<()> {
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
  ensure(root.is_dir(), || pol("plugin source path is not a directory".into()))?;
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
pub fn atomic_write_wasm(dest: &Path, bytes: &[u8]) -> BuildResult<()> {
  validate_wasm_component_header(Some(dest), bytes).map_err(|e| bctx("invalid WASM component", e))?;
  write_file_atomic(dest, bytes, "wasm artifact").map_err(bmsg)
}
fn resolve_cli_sign_key_path(p: &str) -> PathBuf {
  let path = Path::new(p);
  if path.is_absolute() { path.to_path_buf() } else { std::env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| resolve_relative_path(&cwd, p)) }
}

pub fn resolve_plugin_builds(base: &Path, cfgs: &[PluginBuildConfig], opts: &BuildRunOptions) -> BuildResult<Vec<ResolvedPluginBuild>> {
  let target = validate_wasm_build_target(&opts.target).map_err(bmsg)?;
  let join = |p: &str| resolve_relative_path(base, p);
  cfgs
    .iter()
    .enumerate()
    .map(|(i, c)| {
      c.validate()?;
      let (source_dir, output_path) = (join(&c.source), join(&c.output));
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
      let explicit_id = c.id.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(String::from);
      let id = explicit_id.clone().unwrap_or_else(|| format!("plugin-{i}"));
      Ok(ResolvedPluginBuild {
        id,
        explicit_id,
        source_dir,
        toolchain: tc,
        world,
        sign_key_path: c.sign_key.as_deref().map(join).or_else(|| opts.sign_key.as_deref().map(resolve_cli_sign_key_path)),
        watch_ignore: c.watch_ignore.clone(),
        ignore_dirs: c.ignore_dirs.clone(),
        watch_extensions: c.watch_extensions.clone(),
        output_path,
        artifact_path: c.artifact.as_deref().map(join),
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
pub async fn build_single_plugin_with_signing_and_env(
  spec: &ResolvedPluginBuild, cli_key: Option<Arc<MlDsa65SecretKey>>, env_map: Option<&BTreeMap<String, String>>,
) -> BuildResult<PluginBuildSuccess> {
  build_single_plugin_with_timeout(spec, cli_key, env_map, DEFAULT_BUILD_CMD_TIMEOUT, MAX_CMD_OUTPUT_BYTES).await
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
#[doc(hidden)]
pub fn format_build_summary_lines(sum: &BuildSummary, quiet: bool, color_stdout: bool, color_stderr: bool) -> (Vec<String>, Vec<String>) {
  let (mut stdout_lines, mut stderr_lines) = (Vec::new(), Vec::new());
  for o in &sum.outcomes {
    match o {
      PluginBuildOutcome::Success(s) if !quiet => {
        let label = if color_stdout { "\x1b[32mBuilt\x1b[0m" } else { "Built" };
        stdout_lines.push(format!("{label} {} -> {} ({} bytes, {}ms{})", s.id, s.output_path.display(), s.bytes, s.duration_ms, if s.signed { ", signed" } else { "" }));
      }
      PluginBuildOutcome::Success(_) => {}
      PluginBuildOutcome::Failed { id, error } => {
        let label = if color_stderr { format!("\x1b[1;31mFailed to build {id}:\x1b[0m") } else { format!("Failed to build {id}:") };
        stderr_lines.push(format!("{label} {error}"));
      }
    }
  }
  (stdout_lines, stderr_lines)
}
#[derive(Default)]
pub struct BuildExec<'a> {
  pub cli_env: Option<&'a CliEnvResult>,
  pub process_env: Option<&'a BTreeMap<String, String>>,
  pub output: CliOutputOptions,
}
pub async fn run_build(opts: &BuildOptions, exec: BuildExec<'_>, shutdown: impl std::future::Future<Output = ()>) -> BuildResult<i32> {
  #[cfg(not(feature = "json"))]
  if opts.json {
    return Err(bmsg("`cordis build --json` requires the `json` feature"));
  }
  let base_process_env = resolve_base_process_env(exec.process_env, exec.cli_env);
  let mut current_env = match exec.cli_env {
    Some(e) => e.clone(),
    None => load_env_async(&opts.path, &opts.env, Some(&base_process_env)).await?,
  };
  let (env_prefix, config_overrides, output) = (opts.env.env_prefix.as_deref(), opts.config_overrides.as_slice(), exec.output);
  let (mut specs, key) = prepare_builds_async(&opts.path, &opts.build, &current_env, env_prefix, config_overrides).await?;
  if !opts.plugins.is_empty() {
    let selected = select_plugin_ids(&specs, &opts.plugins, &opts.path)?;
    specs.retain(|s| selected.contains(s.id.as_str()));
  }
  let emit = |sum: &BuildSummary| -> BuildResult<()> {
    #[cfg(feature = "json")]
    if opts.json {
      println!("{}", format_build_summary_json(sum)?);
      return Ok(());
    }
    print_build_summary_with_output(sum, output);
    Ok(())
  };
  if specs.is_empty() {
    #[cfg(feature = "json")]
    if opts.json {
      emit(&BuildSummary::default())?;
      return Ok(0);
    }
    if !output.quiet {
      println!("No plugin builds configured in {}", opts.path);
    }
    return Ok(0);
  }
  let sum = build_all_plugins_with_signing_and_env(&specs, opts.build.jobs, key.clone(), Some(current_env.loaded.env.as_map())).await;
  emit(&sum)?;
  if !opts.watch {
    return Ok(i32::from(!sum.all_succeeded()));
  }
  let win = Duration::from_millis(DEFAULT_DEV_DEBOUNCE_MS.max(10));
  let mut wctx = crate::dev::start_watch_context(&specs, &opts.path, DEFAULT_DEV_DEBOUNCE_MS).await?;
  let reload_cfg = crate::dev::WatchReloadConfig::new(
    crate::dev::WatchReloadSpec {
      config_path: opts.path.clone(),
      build: opts.build.clone(),
      env: opts.env.clone(),
      base_process_env,
      config_overrides: config_overrides.to_vec(),
      plugins: opts.plugins.clone(),
    },
    &wctx.fs,
    wctx.fs_debounce_ms,
    &wctx.tx,
    &wctx.overflow,
    "cordis build --watch",
  );
  let mut deb = WatchDebouncer::with_limits(win, win.saturating_mul(4), specs.len().max(1));
  tokio::pin!(shutdown);
  loop {
    let batch = tokio::select! {
      () = &mut shutdown => break,
      b = next_debounced_batch(&mut wctx.rx, &wctx.overflow, &mut deb) => match b { Some(b) => b, None => break }
    };
    let overflowed = batch.overflowed || wctx.overflow.swap(false, Ordering::AcqRel);
    let mut dirty = Vec::new();
    if let Some(reloaded) = reload_cfg.reload_on_batch(&batch.items, overflowed, &specs).await {
      current_env = reloaded.env;
      if let Some((new_specs, new_ws, changed)) = reloaded.specs {
        (specs, wctx.plugin_ws) = (new_specs, new_ws);
        dirty.extend(changed);
      }
    }
    crate::dev::collect_dirty_specs(&specs, &batch.items, overflowed, &mut dirty);
    if !dirty.is_empty() {
      emit(&build_all_plugins_with_signing_and_env(&dirty, opts.build.jobs, key.clone(), Some(current_env.loaded.env.as_map())).await)?;
    }
  }
  drop(wctx);
  Ok(0)
}

pub(crate) fn check_plugin_build_toolchains(
  cfg_val: &ConfigValue, base: &Path, penv: &BTreeMap<String, String>, target: Option<&str>, checks: &mut Vec<DoctorCheck>, missing_targets: &mut Vec<(String, PathBuf, String)>,
) {
  use CheckStatus::*;
  let builds = match extract_plugin_builds(cfg_val) {
    Ok(b) => b,
    Err(e) => return checks.push(crate::commands::dcheck("builds", Fail, e.to_string())),
  };
  let target_triple = match target.map(validate_wasm_build_target).transpose() {
    Ok(t) => t.unwrap_or(DEFAULT_WASM_BUILD_TARGET),
    Err(e) => return checks.push(crate::commands::dcheck("target", Fail, e)),
  };
  for (i, build) in builds.iter().enumerate() {
    let name = format!("toolchain:{}", build.id.as_deref().unwrap_or(&format!("plugin-{i}")));
    let src = resolve_rel(base, &build.source);
    if let Some(prog) = build.build.first() {
      let ok = find_executable(prog, &src, penv).is_some();
      checks.push(if ok {
        crate::commands::dcheck(&name, Pass, format!("custom build command ready ({prog})"))
      } else {
        crate::commands::dcheck_with_fix(
          &name,
          Fail,
          format!("missing custom build binary `{prog}` in PATH"),
          Some(format!("Install `{prog}` or update the `build` command in cordis.yml")),
          None,
          false,
        )
      });
      continue;
    }
    let tc = match resolve_plugin_toolchain(build.toolchain, &src) {
      Ok(tc) => tc,
      Err(e) => {
        checks.push(crate::commands::dcheck(&name, Fail, e.to_string()));
        continue;
      }
    };
    let req = preset_required_binaries(tc);
    let missing: Vec<&str> = req.iter().filter(|p| find_executable(p, &src, penv).is_none()).map(String::as_str).collect();
    if !missing.is_empty() {
      checks.push(crate::commands::dcheck_with_fix(
        &name,
        Fail,
        format!("toolchain={tc} missing required tool(s): {}", missing.join(", ")),
        Some(format!("Install the missing build tool(s) ({}) and ensure they are on PATH", missing.join(", "))),
        None,
        false,
      ));
    } else if tc == PluginToolchain::Rust {
      match check_rust_wasm_target(&src, penv, target_triple) {
        Ok(_) => checks.push(crate::commands::dcheck(&name, Pass, format!("toolchain={tc} ready ({}, target={target_triple})", req.join(", ")))),
        Err((missing_target, msg)) => {
          if missing_target {
            missing_targets.push((name.clone(), src, target_triple.to_owned()));
          }
          let hint = if missing_target { format!("Install Rust target `{target_triple}` via rustup") } else { format!("Ensure `rustc` is installed and target `{target_triple}` is available") };
          checks.push(crate::commands::dcheck_with_fix(&name, Fail, format!("toolchain={tc} {msg}"), Some(hint), Some(format!("rustup target add {target_triple}")), missing_target));
        }
      }
    } else {
      checks.push(crate::commands::dcheck(&name, Pass, format!("toolchain={tc} ready ({})", req.join(", "))));
    }
  }
}

fn safe_tool_env(penv: &BTreeMap<String, String>) -> impl Iterator<Item = (&String, &String)> {
  penv.iter().filter(|(k, _)| k.eq_ignore_ascii_case("PATH") || k.eq_ignore_ascii_case("TMPDIR") || !is_dangerous_env_key(k))
}

pub(crate) fn install_rust_wasm_target(src: &Path, penv: &BTreeMap<String, String>, target: &str) -> Result<String, String> {
  let valid = validate_wasm_build_target(target)?;
  let rustup_bin = find_executable("rustup", src, penv).ok_or_else(|| format!("missing required tool `rustup` in PATH to install target `{valid}`"))?;
  let out = std::process::Command::new(&rustup_bin)
    .args(["target", "add", valid])
    .env_clear()
    .envs(safe_tool_env(penv))
    .output()
    .map_err(|e| format!("failed to execute `{}` target add {valid}: {e}", rustup_bin.display()))?;
  if out.status.success() {
    Ok(format!("installed Rust target `{valid}`"))
  } else {
    let stderr = String::from_utf8_lossy(&out.stderr);
    let detail = stderr.trim();
    Err(if detail.is_empty() { format!("`rustup target add {valid}` exited with {}", out.status) } else { format!("`rustup target add {valid}` failed: {detail}") })
  }
}

pub(crate) async fn build_plugin_for_doctor_async(base: &Path, cfg: &PluginBuildConfig, target: Option<&str>, env_map: &BTreeMap<String, String>) -> Result<String, String> {
  let opts = BuildRunOptions { target: target.unwrap_or(DEFAULT_WASM_BUILD_TARGET).to_owned(), ..Default::default() };
  let specs = resolve_plugin_builds(base, std::slice::from_ref(cfg), &opts).map_err(|e| e.to_string())?;
  let spec = specs.into_iter().next().ok_or_else(|| "no plugin build spec resolved".to_owned())?;
  let step_env = (!spec.uses_preset_build).then(|| env_map.clone());
  let ok = build_single_plugin_with_signing_and_env(&spec, None, step_env.as_ref()).await.map_err(|e| e.to_string())?;
  Ok(format!("built {} -> {} ({} bytes{})", ok.id, ok.output_path.display(), ok.bytes, if ok.signed { ", signed" } else { "" }))
}

fn check_rust_wasm_target(src: &Path, penv: &BTreeMap<String, String>, target: &str) -> Result<String, (bool, String)> {
  let rustc_bin = find_executable("rustc", src, penv).ok_or_else(|| (false, format!("missing required tool `rustc` in PATH to verify target `{target}`")))?;
  let out = std::process::Command::new(&rustc_bin)
    .args(["--print", "sysroot"])
    .env_clear()
    .envs(safe_tool_env(penv))
    .output()
    .map_err(|e| (false, format!("failed to execute `{}` --print sysroot: {e} (ensure `{target}` is installed via `rustup target add {target}`)", rustc_bin.display())))?;
  if !out.status.success() {
    let detail = String::from_utf8_lossy(&out.stderr);
    let d = detail.trim();
    return Err((
      false,
      format!(
        "`rustc --print sysroot` exited with {}{}; ensure target `{target}` is installed (`rustup target add {target}`)",
        out.status,
        if d.is_empty() { String::new() } else { format!(": {d}") }
      ),
    ));
  }
  let sysroot = String::from_utf8_lossy(&out.stdout).trim().to_owned();
  ensure(!(sysroot.is_empty()), || (false, format!("`rustc --print sysroot` returned empty output; ensure target `{target}` is installed (`rustup target add {target}`)")))?;
  if Path::new(&sysroot).join("lib").join("rustlib").join(target).is_dir() {
    Ok(sysroot)
  } else {
    Err((true, format!("missing Rust target `{target}` in sysroot `{sysroot}`; run `rustup target add {target}`")))
  }
}

fn find_executable(prog: &str, source_dir: &Path, penv: &BTreeMap<String, String>) -> Option<PathBuf> {
  let with_exe = |p: PathBuf| -> Option<PathBuf> {
    if p.is_file() {
      return Some(p);
    }
    let ext = std::env::consts::EXE_SUFFIX;
    (!ext.is_empty() && !prog.ends_with(ext)).then(|| PathBuf::from(format!("{}{ext}", p.display()))).filter(|q| q.is_file())
  };
  if prog.contains(['/', '\\']) {
    return with_exe(resolve_rel(source_dir, prog));
  }
  penv.get("PATH").filter(|s| !s.is_empty()).and_then(|pv| std::env::split_paths(pv).find_map(|d| with_exe(d.join(prog))))
}

const PRESET_BUILD_HOST_ENV_ALLOWLIST: &[&str] = &["PATH", "HOME", "USER", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "TERM", "SYSTEMROOT", "WINDIR", "RUSTUP_HOME", "CARGO_TARGET_DIR"];

const CARGO_METADATA_TIMEOUT: Duration = Duration::from_secs(30);

const MAX_PLUGIN_MANIFESTS: usize = 128;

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

fn preset_build_host_env() -> impl Iterator<Item = (&'static str, std::ffi::OsString)> {
  PRESET_BUILD_HOST_ENV_ALLOWLIST.iter().filter_map(|&k| std::env::var_os(k).filter(|v| k != "CARGO_TARGET_DIR" || !v.is_empty()).map(|v| (k, v)))
}

async fn read_stream_bounded<R: tokio::io::AsyncRead + Unpin>(mut reader: R, max_bytes: usize) -> std::io::Result<Vec<u8>> {
  let mut out = Vec::new();
  let mut chunk = [0u8; 8192];
  loop {
    let n = reader.read(&mut chunk).await?;
    if n == 0 {
      break;
    }
    if out.len() < max_bytes {
      let take = n.min(max_bytes - out.len());
      out.extend_from_slice(&chunk[..take]);
    }
  }
  Ok(out)
}

fn run_cargo_metadata(manifest_path: &Path) -> std::result::Result<CargoMetadata, String> {
  let cargo = std::env::var_os("CARGO").filter(|v| !v.is_empty()).unwrap_or_else(|| "cargo".into());
  let mut cmd = std::process::Command::new(cargo);
  cmd.env_clear().envs(preset_build_host_env()).args(["metadata", "--no-deps", "--format-version", "1", "--manifest-path"]).arg(manifest_path);
  let (status, out_bytes, err_bytes) = run_command_bounded_sync(&mut cmd, "cargo metadata", CARGO_METADATA_TIMEOUT, MAX_CMD_OUTPUT_BYTES * 4).map_err(|e| e.to_string())?;
  ensure(status.success(), || format!("cargo metadata failed: {}", String::from_utf8_lossy(&err_bytes).trim()))?;
  serde_json::from_slice(&out_bytes).map_err(|e| format!("parse cargo metadata JSON: {e}"))
}

fn wasm_filename_from_pkg(pkg: &CargoMetaPackage) -> Option<String> {
  let name = pkg.targets.iter().find(|t| t.kind.iter().any(|k| k == "cdylib" || k == "lib")).map(|t| t.name.as_str()).unwrap_or(pkg.name.as_str()).trim();
  (!name.is_empty()).then(|| format!("{}.wasm", name.replace('-', "_")))
}

fn allowed_watch_rel(rel_path: &str, extra_ignore: &HashSet<String>, ignore_matcher: Option<&GlobMatcher>) -> Option<String> {
  let norm = rel_path.replace('\\', "/");
  let t = norm.trim_start_matches("./").trim_start_matches('/');
  (!t.is_empty() && !t.split('/').any(|s| crate::runtime::is_default_ignored_watch_dir(s) || extra_ignore.contains(s)) && !ignore_matcher.is_some_and(|m| m.is_match(t))).then(|| t.to_owned())
}

pub(crate) fn try_source_watch_filter(tc: PluginToolchain, extra_ext: Vec<String>, extra_ignore: HashSet<String>, watch_ignore: &[String]) -> BuildResult<WatchFilter> {
  let m = (!watch_ignore.is_empty()).then(|| GlobMatcher::try_new(watch_ignore).map_err(|e| bctx("invalid watch_ignore glob", e))).transpose()?;
  Ok(WatchFilter::Predicate(Arc::new(move |rel: &str, is_dir: bool| {
    if is_dir { allowed_watch_rel(rel, &extra_ignore, m.as_ref()).is_some() } else { matches_source_watch_path_with_filters(rel, tc, &extra_ext, &extra_ignore, m.as_ref()) }
  })))
}

fn check_no_cargo_config(dir: &Path, lbl: &str, pol: &impl Fn(String) -> BuildError) -> BuildResult<()> {
  let cargo_dir = match cordis_fs::open_dir_nofollow(&dir.join(".cargo")) {
    Ok(d) => d,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
    Err(e) if e.kind() == std::io::ErrorKind::NotADirectory && cordis_fs::open_dir_nofollow(dir).and_then(|d| d.symlink_metadata(".cargo")).is_ok_and(|m| !m.file_type().is_symlink()) => {
      return Ok(());
    }
    Err(_) => return Err(pol(format!("forbidden symlinked `.cargo` in {lbl}"))),
  };
  for (name, rel) in [("config.toml", ".cargo/config.toml"), ("config", ".cargo/config")] {
    ensure(cargo_dir.symlink_metadata(name).is_err(), || pol(format!("forbidden Cargo config `{rel}` in {lbl}")))?;
  }
  Ok(())
}

fn collect_override_paths_from_toml(text: &str, include_ws_deps: bool) -> Vec<(String, String)> {
  let Ok(val) = toml::from_str::<toml::Value>(text) else { return Vec::new() };
  let mut out = Vec::new();
  let push_tbl = |tbl: &toml::map::Map<String, toml::Value>, pfx: &str, out: &mut Vec<(String, String)>| {
    for (k, v) in tbl {
      if let Some(p) = v.get("path").and_then(toml::Value::as_str) {
        out.push((format!("{pfx} `{k}`"), p.to_owned()));
      }
    }
  };
  if let Some(patches) = val.get("patch").and_then(toml::Value::as_table) {
    for (src, tbl) in patches {
      if let Some(t) = tbl.as_table() {
        push_tbl(t, &format!("patch.{src}"), &mut out);
      }
    }
  }
  if let Some(rep) = val.get("replace").and_then(toml::Value::as_table) {
    push_tbl(rep, "replace", &mut out);
  }
  if include_ws_deps && let Some(ws_deps) = val.get("workspace").and_then(|w| w.get("dependencies")).and_then(toml::Value::as_table) {
    push_tbl(ws_deps, "workspace.dependencies", &mut out);
  }
  out
}

fn verified_local_cordis_sdk_dep(root: &Path, dep_raw: &Path, home: Option<&Path>) -> Option<(PathBuf, PathBuf)> {
  let canon_dep = std::fs::canonicalize(dep_raw).ok()?;
  if !canon_dep.is_dir() {
    return None;
  }
  let mpath = canonicalize_under_canon_root(&canon_dep, &canon_dep.join("Cargo.toml"), true).ok()?;
  let text = cordis_fs::read_bounded_string_nofollow(&mpath, MAX_CONFIG_FILE_BYTES).ok()?;
  let val: toml::Value = toml::from_str(&text).ok()?;
  if val.get("package").and_then(|p| p.get("name")).and_then(toml::Value::as_str) != Some("cordis-package-sdk") {
    return None;
  }
  for anc in root.ancestors().skip(1) {
    if home == Some(anc) {
      break;
    }
    if canon_dep.starts_with(anc)
      && let Ok(am) = canonicalize_under_canon_root(anc, &anc.join("Cargo.toml"), true)
      && let Ok(at) = cordis_fs::read_bounded_string_nofollow(&am, MAX_CONFIG_FILE_BYTES)
      && toml::from_str::<toml::Value>(&at).ok().and_then(|v| v.get("workspace").cloned()).is_some()
    {
      return Some((anc.to_path_buf(), canon_dep));
    }
  }
  None
}

fn validate_rust_plugin_source_with_artifact(dir: &Path, id: &str) -> BuildResult<Option<String>> {
  let pol = |reason: String| BuildError::Policy(PluginPolicyError { path: format!("{id} ({})", dir.display()), reason });
  let root = std::fs::canonicalize(dir).map_err(|e| pol(format!("cannot canonicalize source dir: {e}")))?;
  ensure(root.is_dir(), || pol("source path is not a directory".into()))?;
  let home = std::env::var_os("HOME").and_then(|h| std::fs::canonicalize(h).ok());
  check_no_cargo_config(&root, &format!("crate `{}`", root.display()), &pol)?;
  for anc in root.ancestors().skip(1) {
    if home.as_deref() == Some(anc) {
      break;
    }
    check_no_cargo_config(anc, &format!("ancestor `{}`", anc.display()), &pol)?;
  }
  let inside = |base: &Path, t: &Path, lbl: &str, root_lbl: &str| -> BuildResult<PathBuf> {
    canonicalize_under_canon_root(base, t, true).map_err(|e| match e {
      ConfineError::Escapes => pol(format!("{lbl} escapes {root_lbl}")),
      ConfineError::BaseIo(err) | ConfineError::TargetIo(err) => pol(format!("{lbl} unreadable: {err}")),
    })
  };
  let root_manifest = inside(&root, &root.join("Cargo.toml"), &format!("crate `{}` Cargo.toml", root.display()), "crate root")?;
  let root_toml = cordis_fs::read_bounded_string_nofollow(&root_manifest, MAX_CONFIG_FILE_BYTES).map_err(|e| pol(e.to_string()))?;
  let meta = run_cargo_metadata(&root_manifest).map_err(pol)?;
  let ws_root = std::fs::canonicalize(&meta.workspace_root).unwrap_or_else(|_| meta.workspace_root.clone());
  let (enclosing_ws, mut pkg_by_dir) = (ws_root != root, HashMap::<PathBuf, CargoMetaPackage>::with_capacity(meta.packages.len()));
  let (confinement_root, scope_label) = if enclosing_ws { (ws_root.as_path(), "workspace root") } else { (root.as_path(), "plugin root") };
  let index_pkgs = |pkgs: Vec<CargoMetaPackage>, map: &mut HashMap<PathBuf, CargoMetaPackage>| {
    for pkg in pkgs {
      if let Some(p) = pkg.manifest_path.parent() {
        map.entry(std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())).or_insert(pkg);
      }
    }
  };
  index_pkgs(meta.packages, &mut pkg_by_dir);
  let (mut visited, mut queue, mut allowed_sdk_ws) = (HashSet::new(), VecDeque::from([root.clone()]), None::<PathBuf>);
  if !enclosing_ws {
    queue.extend(pkg_by_dir.keys().filter(|&d| *d != root).cloned());
  } else if let Ok(ws_m) = inside(confinement_root, &ws_root.join("Cargo.toml"), "workspace Cargo.toml", scope_label)
    && let Ok(ws_text) = cordis_fs::read_bounded_string_nofollow(&ws_m, MAX_CONFIG_FILE_BYTES)
  {
    for (dlbl, dp) in collect_override_paths_from_toml(&ws_text, false) {
      queue.push_back(inside(confinement_root, &ws_root.join(&dp), &format!("workspace {dlbl}"), scope_label)?);
    }
  }
  while let Some(cdir) = queue.pop_front() {
    if !visited.insert(cdir.clone()) {
      continue;
    }
    ensure(visited.len() <= MAX_PLUGIN_MANIFESTS, || pol(format!("exceeds {} manifests", MAX_PLUGIN_MANIFESTS)))?;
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
    for anc in cdir.ancestors().skip(1).take_while(|a| a.starts_with(&active_confinement)) {
      check_no_cargo_config(anc, &format!("ancestor `{}`", anc.display()), &pol)?;
      if anc == active_confinement {
        break;
      }
    }
    ensure(cordis_fs::open_dir_nofollow(&cdir).map_err(|e| pol(format!("{lbl} unreadable: {e}")))?.symlink_metadata("build.rs").is_err(), || pol(format!("build.rs is forbidden in {lbl}")))?;
    let mpath = inside(&cdir, &cdir.join("Cargo.toml"), &format!("{lbl} Cargo.toml"), "crate root")?;
    let text = if cdir == root { root_toml.clone() } else { cordis_fs::read_bounded_string_nofollow(&mpath, MAX_CONFIG_FILE_BYTES).map_err(|e| pol(e.to_string()))? };
    if !pkg_by_dir.contains_key(&cdir) {
      index_pkgs(run_cargo_metadata(&mpath).map_err(pol)?.packages, &mut pkg_by_dir);
    }
    if let Some(pkg) = pkg_by_dir.get(&cdir) {
      for tgt in &pkg.targets {
        ensure(!tgt.kind.iter().any(|k| k == "custom-build"), || pol(format!("custom package.build is forbidden in {lbl}")))?;
        ensure(!tgt.kind.iter().any(|k| k == "proc-macro"), || pol(format!("proc-macro crates are forbidden in {lbl}")))?;
      }
    }
    let pkg_deps = pkg_by_dir.get(&cdir).into_iter().flat_map(|p| p.dependencies.iter().filter_map(|d| d.path.as_ref().map(|p| (format!("dependency `{}`", d.name), p.clone()))));
    let override_deps = collect_override_paths_from_toml(&text, cdir == root).into_iter().map(|(dlbl, dp)| (dlbl, cdir.join(dp)));
    for (dlbl, dep_raw) in pkg_deps.chain(override_deps) {
      let c = match canonicalize_under_canon_root(&active_confinement, &dep_raw, true) {
        Ok(c) => c,
        Err(ConfineError::Escapes) if pkg_by_dir.contains_key(&cdir) && active_confinement == confinement_root => {
          let Some((sdk_ws, sdk_dir)) = verified_local_cordis_sdk_dep(&root, &dep_raw, home.as_deref()) else { return Err(pol(format!("{dlbl} escapes {scope_label}"))) };
          allowed_sdk_ws = Some(sdk_ws);
          sdk_dir
        }
        Err(ConfineError::Escapes) => return Err(pol(format!("{dlbl} escapes {scope_label}"))),
        Err(ConfineError::BaseIo(err) | ConfineError::TargetIo(err)) => return Err(pol(format!("{dlbl} unreadable: {err}"))),
      };
      if !visited.contains(&c) {
        queue.push_back(c);
      }
    }
  }
  Ok(pkg_by_dir.get(&root).and_then(wasm_filename_from_pkg))
}

async fn build_single_plugin_with_timeout(
  spec: &ResolvedPluginBuild, cli_key: Option<Arc<MlDsa65SecretKey>>, env_map: Option<&BTreeMap<String, String>>, cmd_timeout: Duration, max_output_bytes: usize,
) -> BuildResult<PluginBuildSuccess> {
  let start = Instant::now();
  let (prep_spec, prep_env) = (spec.clone(), env_map.cloned());
  let (cargo_target_root, expected_wasm_name, resolved_steps) = tokio::task::spawn_blocking(move || -> BuildResult<PreparedBuildPlan> {
    if prep_spec.uses_preset_build {
      validate_polyglot_plugin_source(&prep_spec, prep_spec.command_steps())?;
    }
    let expected_wasm_name = if prep_spec.uses_default_cargo { validate_rust_plugin_source_with_artifact(&prep_spec.source_dir, &prep_spec.id)? } else { None };
    if let Some(dir) = non_empty_parent(&prep_spec.output_path) {
      std::fs::create_dir_all(dir).map_err(|e| bctx("create output dir", e))?;
    }
    let cargo_target_root = prep_spec.uses_default_cargo.then(|| resolve_cargo_target_root(&prep_spec, prep_env.as_ref()));
    let steps = prep_spec.command_steps().iter().filter_map(|s| s.split_first().map(|(p, a)| (PathBuf::from(p), p.clone(), a.to_vec()))).collect();
    Ok((cargo_target_root, expected_wasm_name, steps))
  })
  .await
  .map_err(|e| bmsg(format!("build preparation task failed: {e}")))??;
  for (resolved_prog, prog, args) in resolved_steps {
    let mut cmd = tokio::process::Command::new(&resolved_prog);
    cmd.args(&args).current_dir(&spec.source_dir);
    if spec.uses_preset_build {
      cmd.env_clear().envs(preset_build_host_env());
    } else {
      for (k, _) in std::env::vars_os() {
        if k.to_str().is_some_and(|ks| is_dangerous_env_key(ks) && !ks.eq_ignore_ascii_case("PATH") && !ks.eq_ignore_ascii_case("TMPDIR")) {
          cmd.env_remove(&k);
        }
      }
      if let Some(env) = env_map {
        for (k, v) in env {
          if is_dangerous_env_key(k) {
            if std::env::var_os(k).as_deref() != Some(std::ffi::OsStr::new(v)) {
              eprintln!("cordis warning: build skipping dangerous env key `{k}`");
            }
          } else {
            cmd.env(k, v);
          }
        }
      }
    }
    cmd.env("CORDIS_WIT_WORLD", &spec.world);
    if spec.uses_default_cargo
      && prog == "cargo"
      && let Some(ref target_root) = cargo_target_root
    {
      cmd.env("CARGO_TARGET_DIR", target_root);
    }
    let (status, out_bytes, err_bytes) = run_command_bounded(&mut cmd, &prog, cmd_timeout, max_output_bytes).await?;
    if !status.success() {
      let (e, o) = (String::from_utf8_lossy(&err_bytes), String::from_utf8_lossy(&out_bytes));
      let detail = [e.trim(), o.trim()].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join("\n");
      let detail = if detail.is_empty() { status.to_string() } else { detail };
      return Err(bmsg(format!("plugin {:?} failed (`{prog}`): {detail}", spec.id)));
    }
  }
  let post_spec = spec.clone();
  let (byte_len, signed) = tokio::task::spawn_blocking(move || -> BuildResult<(usize, bool)> {
    let src = if post_spec.artifact_path.is_some() {
      post_spec.artifact_path.clone()
    } else if post_spec.uses_default_cargo {
      let dir =
        cargo_target_root.as_deref().ok_or_else(|| bmsg("cargo target root missing for default cargo build"))?.join(&post_spec.target).join(if post_spec.release { "release" } else { "debug" });
      let artifact = match expected_wasm_name {
        Some(n) => {
          let p = dir.join(&n);
          p.is_file().then_some(p).ok_or_else(|| bmsg(format!("expected .wasm artifact `{n}` for {:?} not found in {}", post_spec.id, dir.display())))?
        }
        None => std::fs::read_dir(&dir)
          .ok()
          .into_iter()
          .flatten()
          .flatten()
          .map(|e| e.path())
          .find(|p| p.extension().and_then(|e| e.to_str()) == Some("wasm"))
          .ok_or_else(|| bmsg(format!("no .wasm artifact for {:?} in {}", post_spec.id, dir.display())))?,
      };
      Some(artifact)
    } else {
      None
    };
    let read_path = src.as_deref().unwrap_or(&post_spec.output_path);
    let bytes = cordis_fs::read_bounded_bytes(read_path, MAX_WASM_FILE_BYTES).map_err(|e| bctx(if src.is_some() { "read artifact" } else { "read output" }, e))?;
    if src.is_some() {
      atomic_write_wasm(&post_spec.output_path, &bytes)?;
    } else {
      validate_wasm_component_header(Some(&post_spec.output_path), &bytes).map_err(bmsg)?;
    }
    let sk = match (&post_spec.sign_key_path, cli_key) {
      (Some(p), _) => {
        validate_secret_key_permissions(p).map_err(bmsg)?;
        Some(Arc::new(load_secret_key(p).map_err(bmsg)?))
      }
      (None, k) => k,
    };
    let signed = sk.is_some();
    if let Some(key) = sk {
      let sidecar = load_confined_sidecar_manifest(&post_spec.output_path, None).map_err(bmsg)?.map(|(_, m)| m);
      let plugin_name = crate::signing::resolve_wasm_plugin_name_with_manifest(&post_spec.output_path, None, sidecar.as_ref(), post_spec.explicit_id.as_deref());
      let env = sign_wasm_artifact(&key, &bytes, plugin_name, sidecar.as_ref()).map_err(bmsg)?;
      write_file_atomic(&wasm_signature_sidecar_path(&post_spec.output_path), &encode_wasm_envelope(&env).map_err(bmsg)?, "wasm signature").map_err(bmsg)?;
    }
    Ok((bytes.len(), signed))
  })
  .await
  .map_err(|e| bmsg(format!("build finalization task failed: {e}")))??;
  Ok(PluginBuildSuccess { id: spec.id.clone(), output_path: spec.output_path.clone(), bytes: byte_len, duration_ms: start.elapsed().as_millis() as u64, signed })
}

pub(crate) fn bmsg(m: impl fmt::Display) -> BuildError {
  BuildError::Message(m.to_string())
}

pub(crate) fn bctx(ctx: &str, e: impl fmt::Display) -> BuildError {
  BuildError::Message(format!("{ctx}: {e}"))
}

pub(crate) fn prepare_builds(
  path: &str, opts: &BuildRunOptions, env: &CliEnvResult, env_prefix: Option<&str>, config_overrides: &[(String, String)],
) -> BuildResult<(Vec<ResolvedPluginBuild>, Option<Arc<MlDsa65SecretKey>>)> {
  let p = Path::new(path);
  let resolved = resolve_config_sync(p, env, env_prefix, config_overrides).map_err(bmsg)?;
  let specs = resolve_plugin_builds(parent_dir_or_dot(p), &extract_plugin_builds(&resolved.value)?, opts)?;
  let key = opts
    .sign_key
    .as_deref()
    .map(|k| {
      let kp = Path::new(k);
      validate_secret_key_permissions(kp)?;
      load_secret_key(kp).map(Arc::new)
    })
    .transpose()
    .map_err(bmsg)?;
  Ok((specs, key))
}

pub(crate) fn print_build_summary_with_output(sum: &BuildSummary, output: CliOutputOptions) {
  let (stdout_lines, stderr_lines) = format_build_summary_lines(sum, output.quiet, output.color.should_color_stdout(), output.color.should_color_stderr());
  for line in stdout_lines {
    println!("{line}");
  }
  for line in stderr_lines {
    eprintln!("{line}");
  }
}

#[cfg(feature = "json")]
fn format_build_summary_json(sum: &BuildSummary) -> BuildResult<String> {
  #[derive(serde::Serialize)]
  #[serde(tag = "status", rename_all = "lowercase")]
  enum Outcome<'a> {
    Success { id: &'a str, output_path: std::borrow::Cow<'a, str>, bytes: usize, duration_ms: u64, signed: bool },
    Failed { id: &'a str, error: String },
  }
  #[derive(serde::Serialize)]
  struct Summary<'a> {
    ok: bool,
    outcomes: Vec<Outcome<'a>>,
  }
  let outcomes = sum
    .outcomes
    .iter()
    .map(|o| match o {
      PluginBuildOutcome::Success(s) => Outcome::Success { id: &s.id, output_path: s.output_path.to_string_lossy(), bytes: s.bytes, duration_ms: s.duration_ms, signed: s.signed },
      PluginBuildOutcome::Failed { id, error } => Outcome::Failed { id, error: error.to_string() },
    })
    .collect();
  serde_json::to_string_pretty(&Summary { ok: sum.all_succeeded(), outcomes }).map_err(bmsg)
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

pub(crate) async fn load_env_async(path: &str, env_opts: &EnvLoadOptions, env_map: Option<&BTreeMap<String, String>>) -> BuildResult<CliEnvResult> {
  let (path, env_opts, env_map) = (path.to_owned(), env_opts.clone(), env_map.cloned());
  tokio::task::spawn_blocking(move || load_cli_env_for_config(&path, &env_opts, env_map.as_ref())).await.map_err(|e| bctx("env load task failed", e))?.map_err(|e| bctx("failed to load .env files", e))
}

pub(crate) async fn prepare_builds_async(
  path: &str, build_opts: &BuildRunOptions, env: &CliEnvResult, env_prefix: Option<&str>, config_overrides: &[(String, String)],
) -> BuildResult<(Vec<ResolvedPluginBuild>, Option<Arc<MlDsa65SecretKey>>)> {
  let (path, build_opts, env_owned, prefix_owned, overrides_owned) = (path.to_owned(), build_opts.clone(), env.clone(), env_prefix.map(str::to_owned), config_overrides.to_vec());
  tokio::task::spawn_blocking(move || prepare_builds(&path, &build_opts, &env_owned, prefix_owned.as_deref(), &overrides_owned)).await.map_err(|e| bctx("prepare builds task failed", e))?
}

pub fn collect_build_trust_keys(cli_key: Option<&MlDsa65SecretKey>, specs: &[ResolvedPluginBuild]) -> BuildResult<Vec<MlDsa65PublicKey>> {
  let mut keys = Vec::new();
  let mut seen_ids: HashSet<Blake3Hash> = HashSet::new();
  let mut seen_paths: HashSet<PathBuf> = HashSet::new();
  let mut push_unique = |pk: MlDsa65PublicKey| {
    if seen_ids.insert(pk.key_id()) {
      keys.push(pk);
    }
  };
  if let Some(sk) = cli_key {
    push_unique(sk.public_key());
  }
  for spec in specs {
    if let Some(ref p) = spec.sign_key_path
      && seen_paths.insert(p.clone())
    {
      validate_secret_key_permissions(p).map_err(bmsg)?;
      push_unique(load_secret_key(p).map_err(bmsg)?.public_key());
    }
  }
  Ok(keys)
}

pub async fn collect_build_trust_keys_for_options(opts: &BuildOptions, env: &CliEnvResult) -> BuildResult<Vec<MlDsa65PublicKey>> {
  if opts.allow_unsigned_wasm {
    return Ok(Vec::new());
  }
  let (mut specs, key) = prepare_builds_async(&opts.path, &opts.build, env, opts.env.env_prefix.as_deref(), &opts.config_overrides).await?;
  if !opts.plugins.is_empty() {
    let selected = select_plugin_ids(&specs, &opts.plugins, &opts.path)?;
    specs.retain(|s| selected.contains(s.id.as_str()));
  }
  tokio::task::spawn_blocking(move || collect_build_trust_keys(key.as_deref(), &specs)).await.map_err(|e| bctx("collect build signing public keys task failed", e))?
}

pub(crate) fn check_unselected_signed(specs: &[ResolvedPluginBuild], selected: &HashSet<&str>, cfg: &WorkerConfig) -> BuildResult<()> {
  let unselected: Vec<_> = specs.iter().filter(|s| !selected.contains(s.id.as_str()) && s.output_path.is_file()).collect();
  if unselected.is_empty() {
    return Ok(());
  }
  let base_dir = cfg.base_url.as_ref().map_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")), PathBuf::from);
  let cfg_dir = parent_dir_or_dot(Path::new(&cfg.path));
  let store = (!cfg.trust_keys.is_empty()).then(|| load_trust_store_from_paths_with_fallback(&cfg.trust_keys, Some(&base_dir), Some(cfg_dir)).map_err(bmsg)).transpose()?;
  let unsigned: Vec<&str> = unselected
    .iter()
    .filter(|u| {
      !store.as_ref().is_some_and(|st| {
        let Some(wb) = read_bounded_bytes(&u.output_path, MAX_WASM_FILE_BYTES).ok() else { return false };
        let Ok(sidecar) = load_confined_sidecar_manifest(&u.output_path, Some(cfg_dir)) else { return false };
        let expected_name = crate::signing::resolve_wasm_plugin_name_with_manifest(&u.output_path, None, sidecar.as_ref().map(|(_, m)| m), u.explicit_id.as_deref());
        crate::signing::verify_wasm_bytes_signature(st, &u.output_path, &wb, None, sidecar.as_ref().map(|(_, m)| m), expected_name.as_deref()).is_ok()
      })
    })
    .map(|u| u.id.as_str())
    .collect();
  if unsigned.is_empty() {
    Ok(())
  } else {
    Err(bmsg(format!(
      "unselected plugin(s) [{}] are excluded by `--plugin` and lack a valid ML-DSA-65 signature under configured `--trust-key`s; \
       remove `--plugin`, sign them with `cordis sign-wasm` and pass `--trust-key`, or pass `--allow-unsigned-wasm`",
      unsigned.join(", ")
    )))
  }
}
