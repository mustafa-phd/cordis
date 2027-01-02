use super::fs_ops::validate_template_rel_path;
use crate::ensure;

const MAX_GIT_TEMPLATE_FILES: usize = 512;
const MAX_GIT_TEMPLATE_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_GIT_CLONE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
const MAX_GIT_CLONE_OUTPUT_BYTES: usize = 256 * 1024;

fn validate_authority_no_leading_dash(u: &str, authority: &str) -> Result<(), String> {
  ensure(!authority.is_empty() && !authority.starts_with('-'), || format!("invalid Git template URL `{u}`: invalid authority `{authority}`"))?;
  let (user_part, host_port) = match authority.rsplit_once('@') {
    Some((user, hp)) => (Some(user), hp),
    None => (None, authority),
  };
  if let Some(user) = user_part {
    let uname = user.split_once(':').map_or(user, |(n, _)| n);
    ensure(!uname.is_empty() && !uname.starts_with('-'), || format!("invalid Git template URL `{u}`: username cannot be empty or start with `-`"))?;
  }
  ensure(!host_port.is_empty() && !host_port.starts_with('-'), || format!("invalid Git template URL `{u}`: host cannot be empty or start with `-`"))?;
  Ok(())
}

pub fn validate_git_template_url(raw: &str) -> Result<&str, String> {
  let u = raw.trim();
  ensure(!u.is_empty(), || "external Git template URL cannot be empty".to_owned())?;
  ensure(!u.starts_with('-'), || format!("invalid Git template URL `{u}`: cannot start with `-`"))?;
  ensure(!u.bytes().any(|b| b <= 0x20 || b == 0x7f), || format!("invalid Git template URL `{u}`: contains whitespace or control characters"))?;
  ensure(!u.contains("::"), || format!("invalid Git template URL `{u}`: remote helper syntax (`::`) is not allowed"))?;
  if let Some(rest) = u.strip_prefix("https://").or_else(|| u.strip_prefix("ssh://")) {
    let (authority, path) = rest.split_once('/').ok_or_else(|| format!("invalid Git template URL `{u}`: missing repository path"))?;
    validate_authority_no_leading_dash(u, authority)?;
    ensure(!path.is_empty(), || format!("invalid Git template URL `{u}`: missing host or path"))?;
    return Ok(u);
  }
  if let Some(rest) = u.strip_prefix("file://") {
    ensure(rest.starts_with('/'), || format!("invalid Git template URL `{u}`: `file://` URL must use an absolute path"))?;
    return Ok(u);
  }
  if let Some(rest) = u.strip_prefix("http://") {
    let (authority, path) = rest.split_once('/').ok_or_else(|| format!("invalid Git template URL `{u}`: missing repository path"))?;
    validate_authority_no_leading_dash(u, authority)?;
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = host_port.strip_prefix('[').and_then(|s| s.split_once(']').map(|(h, _)| h)).unwrap_or_else(|| host_port.split(':').next().unwrap_or(""));
    ensure(!path.is_empty() && (host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"), || {
      format!("refusing non-loopback plain HTTP Git template URL `{u}` (use `https://` or `ssh://`)")
    })?;
    return Ok(u);
  }
  if let Some((user_host, path)) = u.split_once(':')
    && let Some((user, host)) = user_host.split_once('@')
    && !user.is_empty()
    && !user.starts_with('-')
    && !host.is_empty()
    && !host.starts_with('-')
    && !host.contains('/')
    && !path.is_empty()
    && !path.starts_with('-')
    && user.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
  {
    return Ok(u);
  }
  Err(format!("unsupported Git template URL `{u}` (expected `https://`, `ssh://`, `file://`, loopback `http://`, or `user@host:path`)"))
}

pub fn validate_git_ref(raw: &str) -> Result<&str, String> {
  let r = raw.trim();
  ensure(!r.is_empty() && r.len() <= 256, || format!("invalid Git ref `{r}`"))?;
  ensure(
    !r.starts_with('-')
      && !r.starts_with('/')
      && !r.ends_with('/')
      && !r.starts_with('.')
      && !r.ends_with('.')
      && !r.contains("..")
      && !r.contains("//")
      && !r.contains("@{")
      && !r.bytes().any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\'))
      && !r.split('/').any(|seg| seg.is_empty() || seg.ends_with(".lock")),
    || format!("invalid Git ref `{r}`"),
  )?;
  Ok(r)
}

pub(super) fn fetch_git_template_files(raw_url: &str, branch: Option<&str>, subdir: Option<&str>) -> Result<Vec<(String, Vec<u8>, bool)>, String> {
  fetch_git_template_files_with_bounds(raw_url, branch, subdir, DEFAULT_GIT_CLONE_TIMEOUT, MAX_GIT_CLONE_OUTPUT_BYTES)
}

#[doc(hidden)]
pub fn fetch_git_template_files_with_bounds(
  raw_url: &str, branch: Option<&str>, subdir: Option<&str>, timeout: std::time::Duration, max_output_bytes: usize,
) -> Result<Vec<(String, Vec<u8>, bool)>, String> {
  let url = validate_git_template_url(raw_url)?;
  let branch_ref = branch.map(validate_git_ref).transpose()?;
  let subdir_rel = subdir.map(|s| validate_template_rel_path(s).map_err(|e| e.to_string())).transpose()?;
  let guard = crate::PrivateTempDir::create("cordis-git-tpl")?;
  let tmp_dir = guard.0.join("repo");
  let mut cmd = std::process::Command::new("git");
  #[cfg(unix)]
  const NULL_PATH: &str = "/dev/null";
  #[cfg(not(unix))]
  const NULL_PATH: &str = "NUL";
  cmd.env("GIT_TERMINAL_PROMPT", "0").env("GIT_CONFIG_NOSYSTEM", "1").args([
    "-c",
    "protocol.ext.allow=never",
    "-c",
    "core.symlinks=false",
    "-c",
    &format!("core.hooksPath={NULL_PATH}"),
    "-c",
    "core.fsmonitor=false",
    "-c",
    "submodule.recurse=false",
    "-c",
    "filter.lfs.smudge=",
    "-c",
    "filter.lfs.process=",
    "-c",
    "filter.lfs.required=false",
    "clone",
    "--depth",
    "1",
    "--no-recurse-submodules",
  ]);
  if let Some(br) = branch_ref {
    cmd.args(["--single-branch", "--branch", br]);
  }
  cmd.arg("--").arg(url).arg(&tmp_dir);
  let (status, _stdout, stderr) = crate::run_command_bounded_sync_raw(&mut cmd, "git clone", timeout, max_output_bytes).map_err(|e| format!("failed to execute `git clone` for `{url}`: {e}"))?;
  ensure(status.success(), || format!("`git clone` failed for `{url}`: {}", String::from_utf8_lossy(&stderr).trim()))?;
  let src_root = match subdir_rel {
    Some(ref rel) => tmp_dir.join(rel),
    None => tmp_dir.clone(),
  };
  let root_meta = std::fs::symlink_metadata(&src_root).map_err(|e| format!("template directory `{}` not found in repository: {e}", src_root.display()))?;
  ensure(root_meta.is_dir() && !root_meta.file_type().is_symlink(), || format!("template subdirectory `{}` is not a regular directory", subdir.unwrap_or(".")))?;
  let mut files: Vec<(String, Vec<u8>, bool)> = Vec::new();
  let mut total_bytes = 0usize;
  let mut stack = vec![(src_root, String::new())];
  while let Some((dir, prefix)) = stack.pop() {
    for entry in std::fs::read_dir(&dir).map_err(|e| format!("read template dir {}: {e}", dir.display()))? {
      let entry = entry.map_err(|e| format!("read template entry: {e}"))?;
      let name = entry.file_name();
      if name == ".git" {
        continue;
      }
      let name_str = name.to_str().ok_or_else(|| format!("non-UTF-8 filename in Git template: {:?}", name))?;
      let rel = if prefix.is_empty() { name_str.to_owned() } else { format!("{prefix}/{name_str}") };
      let path = entry.path();
      let meta = std::fs::symlink_metadata(&path).map_err(|e| format!("stat template entry `{rel}`: {e}"))?;
      ensure(!meta.file_type().is_symlink(), || format!("refusing symlink `{rel}` in external Git template"))?;
      if meta.is_dir() {
        stack.push((path, rel));
      } else if meta.is_file() {
        ensure(files.len() < MAX_GIT_TEMPLATE_FILES, || format!("external Git template exceeds maximum file limit ({MAX_GIT_TEMPLATE_FILES})"))?;
        validate_template_rel_path(&rel).map_err(|e| e.to_string())?;
        let remaining = MAX_GIT_TEMPLATE_BYTES.saturating_sub(total_bytes);
        let bytes = cordis_fs::read_bounded_bytes(&path, remaining).map_err(|e| format!("read template file `{rel}`: {e}"))?;
        total_bytes = total_bytes.saturating_add(bytes.len());
        let is_utf8 = std::str::from_utf8(&bytes).is_ok();
        files.push((rel, bytes, is_utf8));
      }
    }
  }
  ensure(!files.is_empty(), || format!("external Git template `{url}` contains no files"))?;
  files.sort_by(|a, b| a.0.cmp(&b.0));
  Ok(files)
}
