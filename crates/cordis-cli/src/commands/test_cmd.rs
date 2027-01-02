use crate::MAX_CMD_OUTPUT_BYTES;
use crate::cli::TestOptions;
use crate::config::{extract_plugin_builds, resolve_config_sync};
use crate::signing::{PluginBuildConfig, PluginToolchain};
use cordis_fs::{parent_dir_or_dot, resolve_relative_path};
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use tokio::sync::Semaphore;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PluginTestStatus {
  Passed,
  Failed,
  Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PluginTestResult {
  pub plugin: String,
  pub source: String,
  pub toolchain: String,
  pub command: String,
  pub status: PluginTestStatus,
  pub duration_ms: u64,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub exit_code: Option<i32>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub message: Option<String>,
  #[serde(skip_serializing_if = "String::is_empty")]
  pub stdout: String,
  #[serde(skip_serializing_if = "String::is_empty")]
  pub stderr: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TestReport {
  pub config_path: String,
  pub total: usize,
  pub passed: usize,
  pub failed: usize,
  pub skipped: usize,
  pub duration_ms: u64,
  pub results: Vec<PluginTestResult>,
}

impl TestReport {
  pub const fn is_ok(&self) -> bool {
    self.failed == 0
  }
}

fn plugin_label(cfg: &PluginBuildConfig) -> String {
  if let Some(id) = cfg.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
    return id.to_owned();
  }
  Path::new(&cfg.output).file_stem().and_then(|s| s.to_str()).map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).unwrap_or_else(|| cfg.source.clone())
}

fn detect_toolchain(cfg: &PluginBuildConfig, source_dir: &Path) -> PluginToolchain {
  match cfg.toolchain {
    Some(tc) if tc != PluginToolchain::Auto => tc,
    _ => {
      if source_dir.join("Cargo.toml").is_file() {
        PluginToolchain::Rust
      } else if source_dir.join("go.mod").is_file() {
        PluginToolchain::Go
      } else if source_dir.join("tsconfig.json").is_file() {
        PluginToolchain::Ts
      } else if source_dir.join("package.json").is_file() {
        PluginToolchain::Js
      } else if source_dir.join("pyproject.toml").is_file() || source_dir.join("pytest.ini").is_file() {
        PluginToolchain::Python
      } else if source_dir.join("src/plugin.cpp").is_file() {
        PluginToolchain::Cpp
      } else if source_dir.join("src/plugin.c").is_file() {
        PluginToolchain::C
      } else {
        PluginToolchain::Auto
      }
    }
  }
}

fn build_test_argv(toolchain: PluginToolchain, source_dir: &Path, filter: Option<&str>) -> Option<(String, Vec<String>)> {
  let filter = filter.map(str::trim).filter(|s| !s.is_empty());
  match toolchain {
    PluginToolchain::Rust => {
      let mut args = vec!["test".to_owned()];
      if let Some(f) = filter {
        args.push(f.to_owned());
      }
      Some(("cargo".to_owned(), args))
    }
    PluginToolchain::Go => {
      let mut args = vec!["test".to_owned(), "./...".to_owned()];
      if let Some(f) = filter {
        args.push("-run".to_owned());
        args.push(f.to_owned());
      }
      Some(("go".to_owned(), args))
    }
    PluginToolchain::Js | PluginToolchain::Ts => {
      let mut args = vec!["test".to_owned()];
      if let Some(f) = filter {
        args.push("--".to_owned());
        args.push(f.to_owned());
      }
      Some(("npm".to_owned(), args))
    }
    PluginToolchain::Python => {
      let mut args = Vec::new();
      if let Some(f) = filter {
        args.push("-k".to_owned());
        args.push(f.to_owned());
      }
      Some(("pytest".to_owned(), args))
    }
    PluginToolchain::C | PluginToolchain::Cpp => {
      if source_dir.join("CTestTestfile.cmake").is_file() {
        let mut args = vec!["--output-on-failure".to_owned()];
        if let Some(f) = filter {
          args.push("-R".to_owned());
          args.push(f.to_owned());
        }
        Some(("ctest".to_owned(), args))
      } else if source_dir.join("Makefile").is_file() {
        Some(("make".to_owned(), vec!["test".to_owned()]))
      } else {
        None
      }
    }
    PluginToolchain::Auto => None,
  }
}

fn format_argv(prog: &str, args: &[String]) -> String {
  if args.is_empty() { prog.to_owned() } else { format!("{prog} {}", args.join(" ")) }
}

async fn run_single_plugin_test(label: String, source_display: String, source_dir: PathBuf, toolchain: PluginToolchain, filter: Option<String>) -> PluginTestResult {
  let start = Instant::now();
  if !source_dir.is_dir() {
    return PluginTestResult {
      plugin: label,
      source: source_display,
      toolchain: toolchain.as_str().to_owned(),
      command: String::new(),
      status: PluginTestStatus::Failed,
      duration_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
      exit_code: None,
      message: Some(format!("plugin source directory `{}` does not exist", source_dir.display())),
      stdout: String::new(),
      stderr: String::new(),
    };
  }
  let Some((prog, args)) = build_test_argv(toolchain, &source_dir, filter.as_deref()) else {
    return PluginTestResult {
      plugin: label,
      source: source_display,
      toolchain: toolchain.as_str().to_owned(),
      command: String::new(),
      status: PluginTestStatus::Skipped,
      duration_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
      exit_code: None,
      message: Some(format!("no default test runner configured for toolchain `{}`", toolchain.as_str())),
      stdout: String::new(),
      stderr: String::new(),
    };
  };
  let cmd_str = format_argv(&prog, &args);
  let mut cmd = tokio::process::Command::new(&prog);
  cmd.args(&args).current_dir(&source_dir).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
  let mut child = match cmd.spawn() {
    Ok(c) => c,
    Err(e) => {
      return PluginTestResult {
        plugin: label,
        source: source_display,
        toolchain: toolchain.as_str().to_owned(),
        command: cmd_str,
        status: PluginTestStatus::Failed,
        duration_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
        exit_code: None,
        message: Some(format!("failed to spawn `{prog}`: {e}")),
        stdout: String::new(),
        stderr: String::new(),
      };
    }
  };
  let stdout_pipe = child.stdout.take();
  let stderr_pipe = child.stderr.take();
  let out_fut = async move {
    match stdout_pipe {
      Some(p) => crate::read_stream_bounded_raw(p, MAX_CMD_OUTPUT_BYTES).await,
      None => Ok(Vec::new()),
    }
  };
  let err_fut = async move {
    match stderr_pipe {
      Some(p) => crate::read_stream_bounded_raw(p, MAX_CMD_OUTPUT_BYTES).await,
      None => Ok(Vec::new()),
    }
  };
  let (wait_res, out_res, err_res) = tokio::join!(child.wait(), out_fut, err_fut);
  let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
  let stdout = out_res.map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
  let stderr = err_res.map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
  match wait_res {
    Ok(status) if status.success() => PluginTestResult {
      plugin: label,
      source: source_display,
      toolchain: toolchain.as_str().to_owned(),
      command: cmd_str,
      status: PluginTestStatus::Passed,
      duration_ms,
      exit_code: status.code(),
      message: None,
      stdout,
      stderr,
    },
    Ok(status) => PluginTestResult {
      plugin: label,
      source: source_display,
      toolchain: toolchain.as_str().to_owned(),
      command: cmd_str,
      status: PluginTestStatus::Failed,
      duration_ms,
      exit_code: status.code(),
      message: Some(format!("test command exited with {}", status.code().map_or_else(|| "signal".to_owned(), |c| format!("code {c}")))),
      stdout,
      stderr,
    },
    Err(e) => PluginTestResult {
      plugin: label,
      source: source_display,
      toolchain: toolchain.as_str().to_owned(),
      command: cmd_str,
      status: PluginTestStatus::Failed,
      duration_ms,
      exit_code: None,
      message: Some(format!("failed waiting for `{prog}`: {e}")),
      stdout,
      stderr,
    },
  }
}

pub async fn run_test(opts: &TestOptions, process_env: Option<&BTreeMap<String, String>>) -> Result<TestReport, String> {
  let start = Instant::now();
  let config_path = PathBuf::from(&opts.path);
  let env_opts = opts.env.clone();
  let overrides = opts.config_overrides.clone();
  let env_clone = process_env.cloned();
  let config_path_b = config_path.clone();
  let builds = crate::blocking(
    move || -> Result<Vec<PluginBuildConfig>, String> {
      let cfg_str = config_path_b.to_string_lossy().into_owned();
      let env_res = crate::env::load_cli_env_for_config(&cfg_str, &env_opts, env_clone.as_ref()).map_err(|e| e.to_string())?;
      let resolved = resolve_config_sync(&config_path_b, &env_res, env_opts.env_prefix.as_deref(), &overrides).map_err(|e| e.to_string())?;
      extract_plugin_builds(&resolved.value).map_err(|e| e.to_string())
    },
    |e| format!("test discovery task failed: {e}"),
  )
  .await?;

  let cfg_dir = parent_dir_or_dot(&config_path).to_path_buf();
  let selected: Vec<(String, PluginBuildConfig)> = if opts.plugins.is_empty() {
    builds.into_iter().map(|b| (plugin_label(&b), b)).collect()
  } else {
    let want: HashSet<&str> = opts.plugins.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    let mut matched = Vec::new();
    let mut found = HashSet::new();
    for b in builds {
      let lbl = plugin_label(&b);
      if want.contains(lbl.as_str()) || b.id.as_deref().is_some_and(|id| want.contains(id.trim())) {
        found.insert(lbl.clone());
        if let Some(id) = b.id.as_deref() {
          found.insert(id.trim().to_owned());
        }
        matched.push((lbl, b));
      }
    }
    let missing: Vec<&str> = want.iter().copied().filter(|w| !found.contains(*w)).collect();
    if !missing.is_empty() {
      return Err(format!("unknown plugin filter(s) for `cordis test`: {}", missing.join(", ")));
    }
    matched
  };

  if selected.is_empty() {
    return Ok(TestReport {
      config_path: opts.path.clone(),
      total: 0,
      passed: 0,
      failed: 0,
      skipped: 0,
      duration_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
      results: Vec::new(),
    });
  }

  let jobs = opts.jobs.unwrap_or_else(|| std::thread::available_parallelism().map_or(1, usize::from).min(4)).max(1);
  let sem = Arc::new(Semaphore::new(jobs));
  let abort_flag = Arc::new(AtomicBool::new(false));
  let no_fail_fast = opts.no_fail_fast;
  let filter = opts.filter.clone();

  let mut handles = Vec::with_capacity(selected.len());
  for (label, cfg) in selected {
    let source_dir = resolve_relative_path(&cfg_dir, &cfg.source);
    let toolchain = detect_toolchain(&cfg, &source_dir);
    let sem = Arc::clone(&sem);
    let abort = Arc::clone(&abort_flag);
    let filter = filter.clone();
    let source_display = cfg.source.clone();
    handles.push(tokio::spawn(async move {
      let _permit = sem.acquire_owned().await.ok();
      if !no_fail_fast && abort.load(Ordering::Acquire) {
        return PluginTestResult {
          plugin: label,
          source: source_display,
          toolchain: toolchain.as_str().to_owned(),
          command: String::new(),
          status: PluginTestStatus::Skipped,
          duration_ms: 0,
          exit_code: None,
          message: Some("skipped due to earlier failure (pass `--no-fail-fast` to run all)".to_owned()),
          stdout: String::new(),
          stderr: String::new(),
        };
      }
      let res = run_single_plugin_test(label, source_display, source_dir, toolchain, filter).await;
      if res.status == PluginTestStatus::Failed && !no_fail_fast {
        abort.store(true, Ordering::Release);
      }
      res
    }));
  }

  let mut results = Vec::with_capacity(handles.len());
  for h in handles {
    results.push(h.await.map_err(|e| format!("plugin test task panicked: {e}"))?);
  }
  let passed = results.iter().filter(|r| r.status == PluginTestStatus::Passed).count();
  let failed = results.iter().filter(|r| r.status == PluginTestStatus::Failed).count();
  let skipped = results.iter().filter(|r| r.status == PluginTestStatus::Skipped).count();
  Ok(TestReport { config_path: opts.path.clone(), total: results.len(), passed, failed, skipped, duration_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX), results })
}

pub fn format_test_report(report: &TestReport) -> String {
  if report.results.is_empty() {
    return format!("OK: no testable plugins configured in {}", report.config_path);
  }
  let mut out = String::with_capacity(256 + report.results.len() * 96);
  for r in &report.results {
    let tag = match r.status {
      PluginTestStatus::Passed => "[PASS]",
      PluginTestStatus::Failed => "[FAIL]",
      PluginTestStatus::Skipped => "[SKIP]",
    };
    let _ = writeln!(out, "{tag} {} ({}, {}ms)", r.plugin, r.toolchain, r.duration_ms);
    if let Some(ref msg) = r.message {
      let _ = writeln!(out, "  {msg}");
    }
    if r.status == PluginTestStatus::Failed {
      if !r.stdout.trim().is_empty() {
        let _ = writeln!(out, "  stdout:\n{}", r.stdout.trim_end());
      }
      if !r.stderr.trim().is_empty() {
        let _ = writeln!(out, "  stderr:\n{}", r.stderr.trim_end());
      }
    }
  }
  let status_prefix = if report.is_ok() { "OK:" } else { "FAIL:" };
  let _ = write!(out, "{status_prefix} {} passed, {} failed, {} skipped ({}ms)", report.passed, report.failed, report.skipped, report.duration_ms);
  out
}
