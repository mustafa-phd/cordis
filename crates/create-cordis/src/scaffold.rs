use std::io::{self, BufRead, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use flate2::read::GzDecoder;
use tar::Archive;

use crate::args::{format_help, parse_args, CreateArgs, ScaffoldOptions};
use crate::http::{self, is_valid_http_url};
use crate::package_json::update_package_json_str;
use crate::yarn::native::{default_yarn_dirs, stage_yarn_bin, StageYarnOptions};
use crate::yarn::parse_user_agent;

/// Runs the `create-cordis` CLI against `args` in `cwd`, returning the process exit code.
pub async fn run_scaffold(options: ScaffoldOptions, raw_args: &[String], cwd: &Path) -> i32 {
    let args = parse_args(raw_args);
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

    let root_dir = cwd.join(&name);
    let project = root_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&name)
        .to_string();

    if let Err(code) = prepare_dir(&root_dir, &project, &args) {
        return code;
    }

    let timeout = options.timeout_ms.map(Duration::from_millis);
    if let Err(msg) = scaffold_project(&root_dir, &project, &args, &options, cwd, timeout).await {
        println!("error {msg}");
        return 1;
    }

    init_git(&root_dir, &args);
    install_prompt(&root_dir, cwd, &args);

    0
}

fn get_project_name(args: &CreateArgs, options: &ScaffoldOptions) -> Option<String> {
    if let Some(ref p) = args.project {
        return Some(p.clone());
    }
    print!("Project name ({}-app): ", options.name);
    let _ = io::stdout().flush();
    let mut line = String::new();
    match io::stdin().lock().read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                None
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

fn prepare_dir(root_dir: &Path, project: &str, args: &CreateArgs) -> Result<(), i32> {
    match std::fs::metadata(root_dir) {
        Err(_) => {
            std::fs::create_dir_all(root_dir).map_err(|_| 1)?;
            return Ok(());
        }
        Ok(meta) => {
            let message = if meta.is_dir() {
                let mut entries = std::fs::read_dir(root_dir).map_err(|_| 1)?;
                if entries.next().is_none() {
                    return Ok(());
                }
                format!("  Target directory \"{project}\" is not empty.")
            } else {
                format!("  Target \"{project}\" is not a directory.")
            };

            if !args.forced && !args.yes {
                println!("{message}");
                if !confirm("Remove existing files and continue?") {
                    return Err(0);
                }
            }
            if meta.is_dir() {
                std::fs::remove_dir_all(root_dir).map_err(|_| 1)?;
            } else {
                std::fs::remove_file(root_dir).map_err(|_| 1)?;
            }
            std::fs::create_dir_all(root_dir).map_err(|_| 1)?;
        }
    }
    Ok(())
}

fn detect_registry(cwd: &Path) -> Option<String> {
    if let Ok(val) = std::env::var("npm_config_registry") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    let npmrc = cwd.join(".npmrc");
    if let Ok(content) = std::fs::read_to_string(npmrc) {
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(val) = trimmed.strip_prefix("registry=") {
                let v = val.trim();
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    Some("https://registry.npmjs.org".to_string())
}

async fn scaffold_project(
    root_dir: &Path,
    project: &str,
    args: &CreateArgs,
    options: &ScaffoldOptions,
    cwd: &Path,
    timeout: Option<Duration>,
) -> Result<(), String> {
    let raw_registry = if args.has_mirror {
        args.mirror.as_deref().unwrap_or("").trim().to_string()
    } else {
        match detect_registry(cwd) {
            Some(r) => r,
            None => return Err("unable to detect npm registry".to_string()),
        }
    };

    if raw_registry.is_empty() || !is_valid_http_url(&raw_registry) {
        return if raw_registry.is_empty() {
            Err("invalid npm registry".to_string())
        } else {
            Err(format!("invalid npm registry {raw_registry}"))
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
        .map_err(|e| e.to_string())?;
    let remote: serde_json::Value = serde_json::from_slice(&meta_bytes)
        .map_err(|_| format!("invalid registry response from {meta_url}"))?;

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
        return Err(format!("no tarball for {dist_tag}"));
    };

    let tgz_bytes = http::get_bytes(tarball_url, timeout)
        .await
        .map_err(|e| e.to_string())?;
    if tgz_bytes.is_empty() {
        return Err(format!("invalid tarball from {tarball_url}"));
    }

    extract_tarball_strip1(&tgz_bytes, root_dir)
        .map_err(|_| format!("invalid tarball from {tarball_url}"))?;

    let agent = std::env::var("npm_config_user_agent")
        .ok()
        .and_then(|ua| parse_user_agent(&ua));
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
        .map_err(|e| format!("unable to set up yarn: {e}"))?;

    let pkg_path = root_dir.join("package.json");
    let pkg_content = std::fs::read_to_string(&pkg_path)
        .map_err(|_| format!("invalid package.json from {template}"))?;
    let updated = update_package_json_str(&pkg_content, project, args.prod)
        .map_err(|_| format!("invalid package.json from {template}"))?;
    std::fs::write(&pkg_path, updated).map_err(|e| e.to_string())?;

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
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn init_git(root_dir: &Path, args: &CreateArgs) {
    if !args.git || !supports_git() {
        return;
    }
    println!("  Initializing git repository ...");
    let _ = Command::new("git")
        .arg("init")
        .current_dir(root_dir)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    println!("  Done.\n");
}

fn install_prompt(root_dir: &Path, cwd: &Path, args: &CreateArgs) {
    if args.yes {
        return;
    }
    let agent = std::env::var("npm_config_user_agent")
        .ok()
        .and_then(|ua| parse_user_agent(&ua))
        .map(|a| a.name)
        .unwrap_or_else(|| "npm".to_string());

    if confirm("Install and start it now?") {
        let _ = Command::new(&agent)
            .arg("install")
            .current_dir(root_dir)
            .status();
        let _ = Command::new(&agent)
            .args(["run", "start"])
            .current_dir(root_dir)
            .status();
    } else {
        println!("  You can start it later by:\n");
        if root_dir != cwd {
            let related = root_dir.strip_prefix(cwd).unwrap_or(root_dir);
            println!("  cd {}", related.display());
        }
        if agent == "yarn" {
            println!("  yarn");
            println!("  yarn start");
        } else {
            println!("  {agent} install");
            println!("  {agent} run start");
        }
        println!();
    }
}
