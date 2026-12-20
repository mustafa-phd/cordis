use std::io::{self, BufRead, Read, Take, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use flate2::read::GzDecoder;
use tar::Archive;

use crate::args::{format_help, try_parse_args, CreateArgs, ScaffoldOptions};
use crate::http::{self, is_valid_http_url};
use crate::package_json::{is_valid_package_name, to_valid_package_name, update_package_json_str};
use crate::templates::{
    render_template_contents, to_valid_cargo_name, validate_template_rel_path, BuiltinTemplate,
    BUILTIN_TEMPLATES,
};
use crate::yarn::native::{default_yarn_dirs, stage_yarn_bin, StageYarnOptions};
use crate::yarn::{parse_user_agent, StageYarnAgent};

#[derive(Debug, Clone, PartialEq, Eq)]
enum ResolvedTemplate {
    Builtin(BuiltinTemplate),
    Remote(String),
}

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

    let resolved = match resolve_template(&args, &options) {
        Ok(tpl) => tpl,
        Err(StepError::Cancelled) => return 0,
        Err(StepError::Failed(msg)) => {
            eprintln!("error {msg}");
            return 1;
        }
    };

    if args.dry_run {
        return match run_dry_run(&root_dir, &project, &name, &resolved, &args, cwd) {
            Ok(()) => 0,
            Err(StepError::Cancelled) => 0,
            Err(StepError::Failed(msg)) => {
                eprintln!("error {msg}");
                1
            }
        };
    }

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
    if let Err(err) = scaffold_project(
        &root_dir, &project, &resolved, &args, &options, cwd, timeout,
    )
    .await
    {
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

    if let Err(msg) = install_prompt(&root_dir, cwd, &resolved, &args) {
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

fn select_template_interactive() -> Option<BuiltinTemplate> {
    println!("Select a template:");
    for (idx, &tpl) in BUILTIN_TEMPLATES.iter().enumerate() {
        println!("  {}) {:<12} - {}", idx + 1, tpl.name(), tpl.description());
    }
    loop {
        print!("Template [1-3 or name] (rust-server): ");
        let _ = io::stdout().flush();
        let mut line = String::new();
        match io::stdin().lock().read_line(&mut line) {
            Ok(0) | Err(_) => return None,
            Ok(_) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    return Some(BuiltinTemplate::RustServer);
                }
                match trimmed {
                    "1" => return Some(BuiltinTemplate::RustServer),
                    "2" => return Some(BuiltinTemplate::WasmPlugin),
                    "3" => return Some(BuiltinTemplate::TsApp),
                    other => {
                        if let Some(tpl) = BuiltinTemplate::from_name(other) {
                            return Some(tpl);
                        }
                        eprintln!(
                            "Invalid template selection. Enter 1-3 or rust-server, wasm-plugin, ts-app."
                        );
                    }
                }
            }
        }
    }
}

fn resolve_template(
    args: &CreateArgs,
    options: &ScaffoldOptions,
) -> Result<ResolvedTemplate, StepError> {
    if args.has_mirror || args.ref_tag.is_some() {
        let pkg = args
            .template
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&options.template);
        return Ok(ResolvedTemplate::Remote(pkg.to_string()));
    }

    if let Some(tpl) = args
        .template
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok(match BuiltinTemplate::from_name(tpl) {
            Some(builtin) => ResolvedTemplate::Builtin(builtin),
            None => ResolvedTemplate::Remote(tpl.to_string()),
        });
    }

    if args.yes {
        return Ok(ResolvedTemplate::Builtin(BuiltinTemplate::RustServer));
    }

    select_template_interactive()
        .map(ResolvedTemplate::Builtin)
        .ok_or(StepError::Cancelled)
}

fn plan_target_action(
    root_dir: &Path,
    project: &str,
    args: &CreateArgs,
) -> Result<String, StepError> {
    match std::fs::metadata(root_dir) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            Ok(format!("create directory \"{project}\""))
        }
        Err(err) => Err(StepError::Failed(format!(
            "failed to access target \"{project}\": {err}"
        ))),
        Ok(meta) if meta.is_dir() => {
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
                Ok(format!("use existing directory \"{project}\""))
            } else if args.forced {
                Ok(format!(
                    "overwrite non-empty directory \"{project}\" (preserving .git)"
                ))
            } else if args.yes {
                Err(StepError::Failed(format!(
                    "target directory \"{project}\" is not empty. Pass --forced to overwrite."
                )))
            } else {
                Ok(format!(
                    "prompt to overwrite non-empty directory \"{project}\" (preserving .git)"
                ))
            }
        }
        Ok(_) => {
            if args.forced {
                Ok(format!("replace file \"{project}\" with directory"))
            } else if args.yes {
                Err(StepError::Failed(format!(
                    "target \"{project}\" is not a directory. Pass --forced to overwrite."
                )))
            } else {
                Ok(format!(
                    "prompt to replace file \"{project}\" with directory"
                ))
            }
        }
    }
}

fn run_dry_run(
    root_dir: &Path,
    project: &str,
    raw_name: &str,
    resolved: &ResolvedTemplate,
    args: &CreateArgs,
    cwd: &Path,
) -> Result<(), StepError> {
    let target_action = plan_target_action(root_dir, project, args)?;
    println!("  Dry run (no files will be modified)");
    println!("  Target action: {target_action}");

    match resolved {
        ResolvedTemplate::Builtin(tpl) => {
            println!("  Template: {} (built-in offline)", tpl.name());
            println!("  Planned files:");
            for file in tpl.files() {
                validate_template_rel_path(file.path).map_err(StepError::Failed)?;
                if raw_name == "." {
                    println!("    - {}", file.path);
                } else {
                    println!("    - {project}/{}", file.path);
                }
            }
        }
        ResolvedTemplate::Remote(template) => {
            let registry = resolve_registry(args, cwd)?;
            let dist_tag = args
                .ref_tag
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("latest");
            println!("  Template: {template} (remote npm, ref: {dist_tag})");
            println!("  Registry server: {registry}");
            println!("  Planned action: download and extract tarball into {project}");
        }
    }

    if args.git {
        println!("  Planned git: git init");
    }
    println!();
    Ok(())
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

fn resolve_registry(args: &CreateArgs, cwd: &Path) -> Result<String, StepError> {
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

    Ok(raw_registry.trim_end_matches('/').to_string())
}

fn scaffold_builtin_template(
    root_dir: &Path,
    project: &str,
    tpl: BuiltinTemplate,
    args: &CreateArgs,
    options: &ScaffoldOptions,
) -> Result<(), StepError> {
    println!("  Scaffolding {} project in {project} ...", tpl.name());

    let (project_name, crate_name) = if tpl.is_rust() {
        let cargo_name = to_valid_cargo_name(project);
        let crate_ident = cargo_name.replace('-', "_");
        (cargo_name, crate_ident)
    } else {
        let Some(pkg_name) = resolve_package_name(project, args, options) else {
            return Err(StepError::Cancelled);
        };
        (pkg_name.clone(), pkg_name)
    };

    for file in tpl.files() {
        let rel = validate_template_rel_path(file.path).map_err(StepError::Failed)?;
        let target = root_dir.join(&rel);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(|e| StepError::Failed(e.to_string()))?;
        }
        let rendered = render_template_contents(file.contents, &project_name, &crate_name);
        let final_contents = if !tpl.is_rust() && file.path == "package.json" {
            update_package_json_str(&rendered, &project_name, args.prod).map_err(|_| {
                StepError::Failed(format!("invalid package.json from {}", tpl.name()))
            })?
        } else {
            rendered
        };
        std::fs::write(&target, final_contents).map_err(|e| StepError::Failed(e.to_string()))?;
    }

    println!("  Done.\n");
    Ok(())
}

async fn scaffold_project(
    root_dir: &Path,
    project: &str,
    resolved: &ResolvedTemplate,
    args: &CreateArgs,
    options: &ScaffoldOptions,
    cwd: &Path,
    timeout: Option<Duration>,
) -> Result<(), StepError> {
    let template = match resolved {
        ResolvedTemplate::Builtin(tpl) => {
            return scaffold_builtin_template(root_dir, project, *tpl, args, options);
        }
        ResolvedTemplate::Remote(pkg) => pkg.as_str(),
    };

    let registry = resolve_registry(args, cwd)?;
    println!("  Registry server: {registry}");
    println!("  Scaffolding project in {project} ...");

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
        .map_err(|err| StepError::Failed(format!("invalid tarball from {tarball_url}: {err}")))?;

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

/// Maximum total decompressed bytes allowed for a template `.tar.gz` stream (128 MiB).
pub const MAX_DECOMPRESSED_TARBALL_BYTES: u64 = 128 * 1024 * 1024;
/// Maximum decompressed bytes allowed for any single extracted template file (32 MiB).
pub const MAX_TARBALL_ENTRY_BYTES: u64 = 32 * 1024 * 1024;

/// Streaming reader wrapper backed by [`Read::take`] (`limit + 1`) that fails immediately
/// with [`io::ErrorKind::InvalidData`] if the underlying stream produces more than `limit` bytes.
pub(crate) struct BoundedReader<R> {
    inner: Take<R>,
    limit: u64,
    bytes_read: u64,
}

impl<R: Read> BoundedReader<R> {
    pub(crate) fn new(reader: R, limit: u64) -> Self {
        Self {
            inner: reader.take(limit.saturating_add(1)),
            limit,
            bytes_read: 0,
        }
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes_read = self.bytes_read.saturating_add(n as u64);
        if self.bytes_read > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("decompressed size exceeds limit of {} bytes", self.limit),
            ));
        }
        Ok(n)
    }
}

fn create_dir_all_tracked(
    dest: &Path,
    dir: &Path,
    created_dirs: &mut Vec<PathBuf>,
) -> io::Result<()> {
    let Ok(rel) = dir.strip_prefix(dest) else {
        return std::fs::create_dir_all(dir);
    };
    let mut cur = dest.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        if !cur.exists() {
            std::fs::create_dir(&cur)?;
            created_dirs.push(cur.clone());
        }
    }
    Ok(())
}

fn cleanup_partial_extraction(created_files: &[PathBuf], created_dirs: &[PathBuf]) {
    for file in created_files.iter().rev() {
        let _ = std::fs::remove_file(file);
    }
    for dir in created_dirs.iter().rev() {
        let _ = std::fs::remove_dir(dir);
    }
}

/// Extracts a `.tar.gz` archive into `dest`, stripping the leading path component (`strip: 1`),
/// using bounded streaming decompression without buffering the full archive in memory.
pub fn extract_tarball_strip1(tgz_bytes: &[u8], dest: &Path) -> Result<(), String> {
    extract_tarball_strip1_with_limits(
        tgz_bytes,
        dest,
        MAX_DECOMPRESSED_TARBALL_BYTES,
        MAX_TARBALL_ENTRY_BYTES,
    )
}

pub(crate) fn extract_tarball_strip1_with_limits(
    tgz_bytes: &[u8],
    dest: &Path,
    max_total_bytes: u64,
    max_entry_bytes: u64,
) -> Result<(), String> {
    let decoder = BoundedReader::new(GzDecoder::new(tgz_bytes), max_total_bytes);
    let mut archive = Archive::new(decoder);
    let mut created_files = Vec::new();
    let mut created_dirs = Vec::new();

    let result = (|| -> Result<(), String> {
        let entries = archive.entries().map_err(|e| e.to_string())?;
        let mut extracted_any = false;
        let mut remaining_file_budget = max_total_bytes;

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
                create_dir_all_tracked(dest, &target, &mut created_dirs)
                    .map_err(|e| e.to_string())?;
            } else {
                let entry_size = entry.header().size().map_err(|e| e.to_string())?;
                if entry_size > max_entry_bytes {
                    return Err(format!(
                        "archive entry exceeds maximum file size of {max_entry_bytes} bytes"
                    ));
                }
                if entry_size > remaining_file_budget {
                    return Err(format!(
                        "decompressed archive exceeds maximum size of {max_total_bytes} bytes"
                    ));
                }
                if let Some(parent) = target.parent() {
                    create_dir_all_tracked(dest, parent, &mut created_dirs)
                        .map_err(|e| e.to_string())?;
                }
                let mut file = std::fs::File::create(&target).map_err(|e| e.to_string())?;
                created_files.push(target);
                let file_cap = max_entry_bytes.min(remaining_file_budget);
                let mut bounded_entry = BoundedReader::new(&mut entry, file_cap);
                let written = io::copy(&mut bounded_entry, &mut file).map_err(|e| e.to_string())?;
                remaining_file_budget = remaining_file_budget.saturating_sub(written);
            }
            extracted_any = true;
        }

        // Drain any remaining gzip stream bytes (verifying CRC32 trailer and catching post-trailer bombs).
        let mut remaining = archive.into_inner();
        io::copy(&mut remaining, &mut io::sink()).map_err(|e| e.to_string())?;

        if !extracted_any {
            return Err("no entries in archive".to_string());
        }
        Ok(())
    })();

    if result.is_err() {
        cleanup_partial_extraction(&created_files, &created_dirs);
    }
    result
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

fn print_cd_step(root_dir: &Path, cwd: &Path) {
    if root_dir != cwd {
        let related = root_dir.strip_prefix(cwd).unwrap_or(root_dir);
        if !related.as_os_str().is_empty() {
            println!("  cd {}", related.display());
        }
    }
}

fn print_next_steps(
    root_dir: &Path,
    cwd: &Path,
    resolved: &ResolvedTemplate,
    agent: &str,
    installed: bool,
) {
    match resolved {
        ResolvedTemplate::Builtin(BuiltinTemplate::RustServer) => {
            println!("  You can start it later by:\n");
            print_cd_step(root_dir, cwd);
            println!("  cargo run");
            println!();
        }
        ResolvedTemplate::Builtin(BuiltinTemplate::WasmPlugin) => {
            println!("  You can build it later by:\n");
            print_cd_step(root_dir, cwd);
            println!("  cargo build --target wasm32-unknown-unknown --release");
            println!();
        }
        ResolvedTemplate::Builtin(BuiltinTemplate::TsApp) | ResolvedTemplate::Remote(_) => {
            println!("  You can start it later by:\n");
            print_cd_step(root_dir, cwd);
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
    }
}

fn install_prompt(
    root_dir: &Path,
    cwd: &Path,
    resolved: &ResolvedTemplate,
    args: &CreateArgs,
) -> Result<(), String> {
    if matches!(
        resolved,
        ResolvedTemplate::Builtin(BuiltinTemplate::RustServer | BuiltinTemplate::WasmPlugin)
    ) {
        print_next_steps(root_dir, cwd, resolved, "", false);
        return Ok(());
    }

    let detected = detected_user_agent();
    let agent = resolve_package_manager(args.package_manager.as_deref(), detected.as_ref());

    if args.skip_install || args.yes {
        print_next_steps(root_dir, cwd, resolved, &agent, false);
        return Ok(());
    }

    if !confirm("Install dependencies now?") {
        print_next_steps(root_dir, cwd, resolved, &agent, false);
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
        print_next_steps(root_dir, cwd, resolved, &agent, true);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use flate2::write::GzEncoder;
    use flate2::Compression;

    use super::*;

    fn temp_test_dir(tag: &str) -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "cordis-scaffold-unit-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn build_tgz_with_sizes(files: &[(&str, u64)]) -> Vec<u8> {
        let encoder = GzEncoder::new(Vec::new(), Compression::fast());
        let mut builder = tar::Builder::new(encoder);
        for &(name, size) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(size);
            header.set_mode(0o644);
            header.set_cksum();
            let zeros = io::repeat(0u8).take(size);
            builder
                .append_data(&mut header, format!("package/{name}"), zeros)
                .unwrap();
        }
        let encoder = builder.into_inner().unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn bounded_reader_distinguishes_exact_limit_from_overflow() {
        let data = vec![b'a'; 100];
        let mut exact = BoundedReader::new(data.as_slice(), 100);
        let mut out = Vec::new();
        exact.read_to_end(&mut out).unwrap();
        assert_eq!(out.len(), 100);

        let mut over = BoundedReader::new(data.as_slice(), 99);
        let mut out2 = Vec::new();
        let err = over.read_to_end(&mut out2).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("exceeds limit of 99 bytes"));
    }

    #[test]
    fn extract_tarball_strip1_enforces_entry_and_total_limits_with_cleanup() {
        let dir_ok = temp_test_dir("exact-entry");
        let tgz_ok = build_tgz_with_sizes(&[("a.bin", 1024)]);
        extract_tarball_strip1_with_limits(&tgz_ok, &dir_ok, 16 * 1024, 1024).unwrap();
        assert_eq!(std::fs::metadata(dir_ok.join("a.bin")).unwrap().len(), 1024);

        // Second file exceeds entry limit -> first extracted file must be cleaned up.
        let dir_cleanup = temp_test_dir("cleanup");
        std::fs::create_dir_all(dir_cleanup.join(".git")).unwrap();
        std::fs::write(dir_cleanup.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let tgz_over_entry = build_tgz_with_sizes(&[("first.txt", 16), ("nested/big.bin", 1025)]);
        let err =
            extract_tarball_strip1_with_limits(&tgz_over_entry, &dir_cleanup, 64 * 1024, 1024)
                .unwrap_err();
        assert!(err.contains("exceeds"), "err: {err}");
        assert!(!dir_cleanup.join("first.txt").exists());
        assert!(!dir_cleanup.join("nested").exists());
        assert!(dir_cleanup.join(".git/HEAD").exists());

        // Total stream exceeds max_total_bytes even though each file is under max_entry_bytes.
        let dir_total = temp_test_dir("over-total");
        let tgz_over_total = build_tgz_with_sizes(&[("a.bin", 1024), ("b.bin", 1024)]);
        let err_total = extract_tarball_strip1_with_limits(&tgz_over_total, &dir_total, 2048, 2048)
            .unwrap_err();
        assert!(err_total.contains("exceeds"), "err_total: {err_total}");
        assert!(!dir_total.join("a.bin").exists());
        assert!(!dir_total.join("b.bin").exists());

        let _ = std::fs::remove_dir_all(&dir_ok);
        let _ = std::fs::remove_dir_all(&dir_cleanup);
        let _ = std::fs::remove_dir_all(&dir_total);
    }

    #[test]
    fn extract_tarball_strip1_rejects_oversized_gzip_bomb() {
        let dir = temp_test_dir("gzip-bomb");
        // Five 30 MiB zero-filled files = 150 MiB total (> 128 MiB limit), compresses to ~150 KiB.
        let bomb = build_tgz_with_sizes(&[
            ("part1.bin", 30 * 1024 * 1024),
            ("part2.bin", 30 * 1024 * 1024),
            ("part3.bin", 30 * 1024 * 1024),
            ("part4.bin", 30 * 1024 * 1024),
            ("part5.bin", 30 * 1024 * 1024),
        ]);
        assert!(
            bomb.len() < 2 * 1024 * 1024,
            "bomb should compress small: {} bytes",
            bomb.len()
        );
        let err = extract_tarball_strip1(&bomb, &dir).unwrap_err();
        assert!(err.contains("exceeds"), "err: {err}");
        assert!(std::fs::read_dir(&dir).unwrap().next().is_none());

        // Also test single 40 MiB file (> 32 MiB per-entry limit).
        let single_bomb = build_tgz_with_sizes(&[("big.bin", 40 * 1024 * 1024)]);
        let err2 = extract_tarball_strip1(&single_bomb, &dir).unwrap_err();
        assert!(err2.contains("exceeds"), "err2: {err2}");
        assert!(!dir.join("big.bin").exists());

        // Also test gzip bomb hidden after the tar end-of-archive marker.
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        {
            let mut builder = tar::Builder::new(&mut encoder);
            let mut header = tar::Header::new_gnu();
            header.set_size(2);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "package/a.txt", &b"ok"[..])
                .unwrap();
            builder.finish().unwrap();
        }
        let chunk = vec![0u8; 1024 * 1024];
        for _ in 0..130 {
            encoder.write_all(&chunk).unwrap();
        }
        let trailing_bomb = encoder.finish().unwrap();
        let err3 = extract_tarball_strip1(&trailing_bomb, &dir).unwrap_err();
        assert!(err3.contains("exceeds"), "err3: {err3}");
        assert!(!dir.join("a.txt").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
