use std::path::Path;
use std::process::{Command, Stdio};

use crate::args::CreateArgs;

pub(super) fn supports_git() -> bool {
    Command::new("git")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

pub(super) fn missing_git_error() -> String {
    "requested `--git`, but the `git` binary was not found on PATH; install `git` or omit `--git`"
        .to_string()
}

pub(super) fn validate_git_if_requested(args: &CreateArgs) -> Result<(), String> {
    if args.git && !supports_git() {
        return Err(missing_git_error());
    }
    Ok(())
}

pub(super) fn init_git(root_dir: &Path, args: &CreateArgs) -> Result<(), String> {
    if !args.git {
        return Ok(());
    }
    if !supports_git() {
        return Err(missing_git_error());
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
