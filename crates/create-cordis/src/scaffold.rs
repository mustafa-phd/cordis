use std::io::{self, BufRead, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use flate2::read::GzDecoder;
use tar::Archive;

use crate::args::{format_help, try_parse_args, CreateArgs, ScaffoldOptions};
use crate::http::{self, is_valid_http_url};
use crate::package_json::{is_valid_package_name, to_valid_package_name, update_package_json_str};
use crate::yarn::native::{default_yarn_dirs, stage_yarn_bin, StageYarnOptions};
use crate::yarn::{parse_user_agent, StageYarnAgent};

enum StepError {
    Cancelled,
    Failed(String),
}

/// Runs the `create-cordis` CLI against `args` in `cwd`, returning the process exit code.
pub async fn run_scaffold(options: ScaffoldOptions, raw_args: &[String], cwd: &Path) -> i32 {
    let args = match try_parse_args(raw_args) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("error {err}");
            return 1;
        }
    };
    if args.help {
        println!("{}", format_help(Some(&options.name)));
        return 0;
    }
    if args.version {
        println!("{}", options.version);
        return 0;
    }

    println!();
    println!("  create {}  v{}", options.name, options.version);
    println!();

    let name = match get_project_name(&args, &options) {
        Some(n) => n,
        None => return 0,
    };

    let root_dir = if name == "." {
        cwd.to_path_buf()
    } else {
        cwd.join(&name)
    };
    let project = root_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&name)
        .to_string();

    if let Err(err) = prepare_dir(&root_dir, &project, &args) {
        return match err {
            StepError::Cancelled => 0,
            StepError::Failed(msg) => {
                eprintln!("error {msg}");
                1
            }
        };
    }

    let timeout = options.timeout_ms.map(Duration::from_millis);
    if let Err(err) = scaffold_project(&root_dir, &project, &args, &options, cwd, timeout).await {
        return match err {
            StepError::Cancelled => 0,
            StepError::Failed(msg) => {
                eprintln!("error {msg}");
                1
            }
        };
    }

    if let Err(msg) = init_git(&root_dir, &args) {
        eprintln!("error {msg}");
        return 1;
    }

    if let Err(msg) = install_prompt(&root_dir, cwd, &args) {
        eprintln!("error {msg}");
        return 1;
    }

    0
}

fn default_project_name(options: &ScaffoldOptions) -> String {
    if options.name.is_empty() {
        "cordis-app".to_string()
    } else {
        format!("{}-app", options.name)
    }
}

fn get_project_name(args: &CreateArgs, options: &ScaffoldOptions) -> Option<String> {
    if let Some(ref p) = args.project {
        return Some(p.clone());
    }
    let default_name = default_project_name(options);
    if args.yes {
        return Some(default_name);
    }
    print!("Project name ({default_name}): ");
    let _ = io::stdout().flush();
    let mut line = String::new();
    match io::stdin().lock().read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                Some(default_name)
            } else {
                Some(trimmed.to_string())
            }
        }
    }
}

fn confirm(message: &str) -> bool {
    print!("{message} (Y/n) ");
    let _ = io::stdout().flush();
    let mut line = String::new();
    match io::stdin().lock().read_line(&mut line) {
        Ok(0) | Err(_) => false,
        Ok(_) => {
            let trimmed = line.trim().to_ascii_lowercase();
            trimmed.is_empty() || trimmed == "y" || trimmed == "yes"
        }
    }
}

fn prepare_dir(root_dir: &Path, project: &str, args: &CreateArgs) -> Result<(), StepError> {
    match std::fs::metadata(root_dir) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            std::fs::create_dir_all(root_dir).map_err(|e| {
                StepError::Failed(format!("failed to create directory \"{project}\": {e}"))
            })?;
            return Ok(());
        }
        Err(err) => {
            return Err(StepError::Failed(format!(
                "failed to access target \"{project}\": {err}"
            )));
        }
        Ok(meta) => {
            let is_dir = meta.is_dir();
            let (prompt_msg, yes_err_msg) = if is_dir {
                let mut is_empty = true;
                for entry_res in std::fs::read_dir(root_dir).map_err(|e| {
                    StepError::Failed(format!(
                        "failed to read target directory \"{project}\": {e}"
                    ))
                })? {
                    let entry = entry_res.map_err(|e| {
                        StepError::Failed(format!(
                            "failed to read target directory \"{project}\": {e}"
                        ))
                    })?;
                    if entry.file_name() != ".git" {
                        is_empty = false;
                        break;
                    }
                }
                if is_empty {
                    return Ok(());
                }
                (
                    format!("  Target directory \"{project}\" is not empty."),
                    format!(
                        "target directory \"{project}\" is not empty. Pass --forced to overwrite."
                    ),
                )
            } else {
                (
                    format!("  Target \"{project}\" is not a directory."),
                    format!("target \"{project}\" is not a directory. Pass --forced to overwrite."),
                )
            };

            if !args.forced {
                if args.yes {
                    return Err(StepError::Failed(yes_err_msg));
                }
                println!("{prompt_msg}");
                if !confirm("Remove existing files and continue?") {
                    return Err(StepError::Cancelled);
                }
            }

            if is_dir {
                for entry_res in std::fs::read_dir(root_dir).map_err(|e| {
                    StepError::Failed(format!(
                        "failed to read target directory \"{project}\": {e}"
                    ))
                })? {
                    let entry = entry_res.map_err(|e| {
                        StepError::Failed(format!(
                            "failed to read target directory \"{project}\": {e}"
                        ))
                    })?;
                    if entry.file_name() == ".git" {
                        continue;
                    }
                    let path = entry.path();
                    let file_type = entry.file_type().map_err(|e| {
                        StepError::Failed(format!("failed to inspect \"{}\": {e}", path.display()))
                    })?;
                    if file_type.is_dir() {
                        std::fs::remove_dir_all(&path).map_err(|e| {
                            StepError::Failed(format!(
                                "failed to remove \"{}\": {e}",
                                path.display()
                            ))
                        })?;
                    } else {
                        std::fs::remove_file(&path).map_err(|e| {
                            StepError::Failed(format!(
                                "failed to remove \"{}\": {e}",
                                path.display()
                            ))
                        })?;
                    }
                }
            } else {
                std::fs::remove_file(root_dir).map_err(|e| {
                    StepError::Failed(format!("failed to remove \"{project}\": {e}"))
                })?;
                std::fs::create_dir_all(root_dir).map_err(|e| {
                    StepError::Failed(format!("failed to create directory \"{project}\": {e}"))
                })?;
            }
        }
    }
    Ok(())
}

fn parse_registry_from_npmrc(content: &str) -> Option<String> {
    let mut found = None;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some((key, val)) = trimmed.split_once('=') {
            if key.trim() == "registry" {
                let v = val.trim().trim_matches('"').trim_matches('\'').trim();
                if !v.is_empty() {
                    found = Some(v.to_string());
                }
            }
        }
    }
    found
}

fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        .map(PathBuf::from)
}

fn detect_registry(cwd: &Path) -> Option<String> {
    if let Ok(val) = std::env::var("npm_config_registry") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Ok(content) = std::fs::read_to_string(cwd.join(".npmrc")) {
        if let Some(reg) = parse_registry_from_npmrc(&content) {
            return Some(reg);
        }
    }
    if let Some(home) = user_home_dir() {
        if let Ok(content) = std::fs::read_to_string(home.join(".npmrc")) {
            if let Some(reg) = parse_registry_from_npmrc(&content) {
                return Some(reg);
            }
        }
    }
    Some("https://registry.npmjs.org".to_string())
}

fn detected_user_agent() -> Option<StageYarnAgent> {
    std::env::var("npm_config_user_agent")
        .ok()
        .and_then(|ua| parse_user_agent(&ua))
}

fn resolve_stage_yarn_agent(
    explicit_pm: Option<&str>,
    detected: Option<StageYarnAgent>,
) -> Option<StageYarnAgent> {
    match explicit_pm {
        Some("yarn") => match detected {
            Some(agent) if agent.name == "yarn" => Some(agent),
            _ => Some(StageYarnAgent {
                name: "yarn".to_string(),
                version: None,
            }),
        },
        Some(other) => Some(StageYarnAgent {
            name: other.to_string(),
            version: None,
        }),
        None => detected,
    }
}

fn resolve_package_manager(explicit_pm: Option<&str>, detected: Option<&StageYarnAgent>) -> String {
    explicit_pm
        .map(str::to_string)
        .or_else(|| detected.map(|a| a.name.clone()))
        .unwrap_or_else(|| "npm".to_string())
}

fn resolve_package_name(
    project: &str,
    args: &CreateArgs,
    options: &ScaffoldOptions,
) -> Option<String> {
    if is_valid_package_name(project) {
        return Some(project.to_string());
    }
    let sanitized = to_valid_package_name(project);
    let fallback = if is_valid_package_name(&sanitized) {
        sanitized
    } else {
        default_project_name(options)
    };
    if args.yes {
        return Some(fallback);
    }
    loop {
        print!("Package name ({fallback}): ");
        let _ = io::stdout().flush();
        let mut line = String::new();
        match io::stdin().lock().read_line(&mut line) {
            Ok(0) | Err(_) => return None,
            Ok(_) => {
                let trimmed = line.trim();
                let candidate = if trimmed.is_empty() {
                    fallback.as_str()
                } else {
                    trimmed
                };
                if is_valid_package_name(candidate) {
                    return Some(candidate.to_string());
                }
                eprintln!("Invalid package.json name");
            }
        }
    }
}

async fn scaffold_project(
    root_dir: &Path,
    project: &str,
    args: &CreateArgs,
    options: &ScaffoldOptions,
    cwd: &Path,
    timeout: Option<Duration>,
) -> Result<(), StepError> {
    let raw_registry = if args.has_mirror {
        args.mirror.as_deref().unwrap_or("").trim().to_string()
    } else {
        match detect_registry(cwd) {
            Some(r) => r,
            None => {
                return Err(StepError::Failed(
                    "unable to detect npm registry".to_string(),
                ))
            }
        }
    };

    if raw_registry.is_empty() || !is_valid_http_url(&raw_registry) {
        return if raw_registry.is_empty() {
            Err(StepError::Failed("invalid npm registry".to_string()))
        } else {
            Err(StepError::Failed(format!(
                "invalid npm registry {raw_registry}"
            )))
        };
    }

    let registry = raw_registry.trim_end_matches('/').to_string();
    println!("  Registry server: {registry}");
    println!("  Scaffolding project in {project} ...");

    let template = args
        .template
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&options.template);

    let meta_url = format!("{registry}/{template}");
    let meta_bytes = http::get_bytes(&meta_url, timeout)
        .await
        .map_err(|e| StepError::Failed(e.to_string()))?;
    let remote: serde_json::Value = serde_json::from_slice(&meta_bytes)
        .map_err(|_| StepError::Failed(format!("invalid registry response from {meta_url}")))?;

    let dist_tag = args
        .ref_tag
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("latest");
    let version = remote
        .get("dist-tags")
        .and_then(|dt| dt.get(dist_tag))
        .and_then(|v| v.as_str());
    let tarball = version
        .and_then(|ver| remote.get("versions").and_then(|vs| vs.get(ver)))
        .and_then(|v| v.get("dist"))
        .and_then(|d| d.get("tarball"))
        .and_then(|t| t.as_str());

    let Some(tarball_url) = tarball else {
        return Err(StepError::Failed(format!("no tarball for {dist_tag}")));
    };

    let tgz_bytes = http::get_bytes(tarball_url, timeout)
        .await
        .map_err(|e| StepError::Failed(e.to_string()))?;
    if tgz_bytes.is_empty() {
        return Err(StepError::Failed(format!(
            "invalid tarball from {tarball_url}"
        )));
    }

    extract_tarball_strip1(&tgz_bytes, root_dir)
        .map_err(|_| StepError::Failed(format!("invalid tarball from {tarball_url}")))?;

    let agent = resolve_stage_yarn_agent(args.package_manager.as_deref(), detected_user_agent());
    let (cache_dir, temp_dir) = default_yarn_dirs();
    let yarn_opts = StageYarnOptions {
        root_dir: root_dir.to_path_buf(),
        registry: registry.clone(),
        agent,
        cache_dir,
        temp_dir,
        timeout,
    };
    stage_yarn_bin(&yarn_opts)
        .await
        .map_err(|e| StepError::Failed(format!("unable to set up yarn: {e}")))?;

    let pkg_path = root_dir.join("package.json");
    let pkg_content = std::fs::read_to_string(&pkg_path)
        .map_err(|_| StepError::Failed(format!("invalid package.json from {template}")))?;
    let Some(package_name) = resolve_package_name(project, args, options) else {
        return Err(StepError::Cancelled);
    };
    let updated = update_package_json_str(&pkg_content, &package_name, args.prod)
        .map_err(|_| StepError::Failed(format!("invalid package.json from {template}")))?;
    std::fs::write(&pkg_path, updated).map_err(|e| StepError::Failed(e.to_string()))?;

    println!("  Done.\n");
    Ok(())
}

/// Extracts a `.tar.gz` archive into `dest`, stripping the leading path component (`strip: 1`).
pub fn extract_tarball_strip1(tgz_bytes: &[u8], dest: &Path) -> Result<(), String> {
    let mut decoder = GzDecoder::new(tgz_bytes);
    // Verify gzip header/stream is valid by reading decompressed tar bytes first.
    let mut tar_bytes = Vec::new();
    decoder
        .read_to_end(&mut tar_bytes)
        .map_err(|e| e.to_string())?;
    if tar_bytes.is_empty() {
        return Err("empty archive".to_string());
    }

    let mut archive = Archive::new(tar_bytes.as_slice());
    let entries = archive.entries().map_err(|e| e.to_string())?;
    let mut extracted_any = false;

    for entry_res in entries {
        let mut entry = entry_res.map_err(|e| e.to_string())?;
        let raw_path = entry.path().map_err(|e| e.to_string())?.into_owned();

        // Strip leading component and guard against path traversal.
        let mut components = raw_path.components();
        components.next();
        let mut rel = PathBuf::new();
        for comp in components {
            match comp {
                Component::Normal(part) => rel.push(part),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err("unsafe path in archive".to_string());
                }
            }
        }
        if rel.as_os_str().is_empty() {
            continue;
        }
        let target = dest.join(&rel);
        if entry.header().entry_type().is_dir() {
            std::fs::create_dir_all(&target).map_err(|e| e.to_string())?;
        } else {
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let mut file = std::fs::File::create(&target).map_err(|e| e.to_string())?;
            io::copy(&mut entry, &mut file).map_err(|e| e.to_string())?;
        }
        extracted_any = true;
    }

    if !extracted_any {
        return Err("no entries in archive".to_string());
    }
    Ok(())
}

fn supports_git() -> bool {
    Command::new("git")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn init_git(root_dir: &Path, args: &CreateArgs) -> Result<(), String> {
    if !args.git || !supports_git() {
        return Ok(());
    }
    println!("  Initializing git repository ...");
    let output = Command::new("git")
        .arg("init")
        .current_dir(root_dir)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed to run git init: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return if stderr.is_empty() {
            Err(format!("git init failed with status {}", output.status))
        } else {
            Err(format!("git init failed: {stderr}"))
        };
    }
    println!("  Done.\n");
    Ok(())
}

fn print_next_steps(root_dir: &Path, cwd: &Path, agent: &str, installed: bool) {
    println!("  You can start it later by:\n");
    if root_dir != cwd {
        let related = root_dir.strip_prefix(cwd).unwrap_or(root_dir);
        if !related.as_os_str().is_empty() {
            println!("  cd {}", related.display());
        }
    }
    if !installed {
        if agent == "yarn" {
            println!("  yarn");
        } else {
            println!("  {agent} install");
        }
    }
    if agent == "yarn" {
        println!("  yarn start");
    } else {
        println!("  {agent} run start");
    }
    println!();
}

fn install_prompt(root_dir: &Path, cwd: &Path, args: &CreateArgs) -> Result<(), String> {
    let detected = detected_user_agent();
    let agent = resolve_package_manager(args.package_manager.as_deref(), detected.as_ref());

    if args.skip_install || args.yes {
        print_next_steps(root_dir, cwd, &agent, false);
        return Ok(());
    }

    if !confirm("Install dependencies now?") {
        print_next_steps(root_dir, cwd, &agent, false);
        return Ok(());
    }

    let install_status = Command::new(&agent)
        .arg("install")
        .current_dir(root_dir)
        .status()
        .map_err(|e| format!("failed to run `{agent} install`: {e}"))?;
    if !install_status.success() {
        return Err(format!(
            "`{agent} install` failed with status {install_status}"
        ));
    }

    if confirm("Start the application now?") {
        let start_status = Command::new(&agent)
            .args(["run", "start"])
            .current_dir(root_dir)
            .status()
            .map_err(|e| format!("failed to run `{agent} run start`: {e}"))?;
        if !start_status.success() {
            return Err(format!(
                "`{agent} run start` failed with status {start_status}"
            ));
        }
    } else {
        print_next_steps(root_dir, cwd, &agent, true);
    }

    Ok(())
}
