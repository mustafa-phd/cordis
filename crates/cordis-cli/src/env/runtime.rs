use super::*;

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod rt_fs {
  use super::*;
  #[derive(Debug, Clone)]
  pub struct FsFileReader {
    base_dir: std::path::PathBuf,
    anchor: Option<std::sync::Arc<CapDir>>,
  }
  impl FsFileReader {
    pub fn new(base_dir: impl Into<std::path::PathBuf>) -> Self {
      let base_dir = base_dir.into();
      let anchor = open_dir_leaf_nofollow(&base_dir).ok().map(std::sync::Arc::new);
      Self { base_dir, anchor }
    }
  }
  pub fn read_bounded_regular_file(target: &std::path::Path, display_path: &std::path::Path, max_bytes: usize) -> Result<String, EnvError> {
    read_bounded_string_display(target, display_path, max_bytes).map_err(|e| map_env_io(&e, display_path))
  }
  pub fn resolve_effective_mode(opts: &EnvLoadOptions, penv: &BTreeMap<String, String>) -> String {
    effective_mode_str(opts.mode.as_deref(), penv).to_string()
  }
  pub fn resolve_base_process_env(process_env: Option<&BTreeMap<String, String>>, cli_env: Option<&CliEnvResult>) -> BTreeMap<String, String> {
    process_env.cloned().or_else(|| cli_env.map(|e| extract_process_env(&e.loaded))).unwrap_or_else(|| std::env::vars().collect())
  }
  impl FileReader for ExplicitCliEnvReader {
    fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
      ensure(!path.as_bytes().contains(&0), || EnvError::Config(format!("{path}: path contains NUL byte")))?;
      let full = cordis_fs::resolve_relative_path(&self.0, path);
      let bytes = full.as_os_str().as_encoded_bytes();
      let ends_dot = bytes == b"." || bytes == b".." || bytes.ends_with(b"/.") || bytes.ends_with(b"/..") || (cfg!(windows) && (bytes.ends_with(b"\\.") || bytes.ends_with(b"\\..")));
      let Some(name) = (!ends_dot).then(|| full.file_name()).flatten() else {
        return Err(map_env_io(&std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no file name"), &full));
      };
      let canon_parent = std::fs::canonicalize(cordis_fs::parent_dir_or_dot(&full)).map_err(|e| map_env_io(&e, &full))?;
      let target = canon_parent.join(name);
      read_bounded_regular_file(&target, &full, DEFAULT_MAX_ENV_FILE_BYTES)
    }
  }
  fn map_env_io(e: &std::io::Error, p: &std::path::Path) -> EnvError {
    let d = p.display();
    match e.kind() {
      std::io::ErrorKind::NotFound => EnvError::NotFound(d.to_string()),
      std::io::ErrorKind::PermissionDenied => EnvError::PermissionDenied(format!("{d}: {e}")),
      _ => EnvError::Io(if e.to_string().starts_with(&format!("{d}: ")) { e.to_string() } else { format!("{d}: {e}") }),
    }
  }
  pub fn resolve_cli_env_files(opts: &EnvLoadOptions, penv: &BTreeMap<String, String>) -> Result<Vec<String>, EnvError> {
    let false = opts.env_files.is_empty() else { return try_resolve_env_files(&EnvConfig { mode: opts.mode.clone(), ..EnvConfig::default() }, penv) };
    opts
      .env_files
      .iter()
      .map(|raw| {
        ensure(!raw.as_bytes().contains(&0), || EnvError::Config("env_file_path must not contain NUL bytes".into()))?;
        let t = raw.trim();
        ensure(!t.is_empty(), || EnvError::Config("env_file_path must not contain empty file paths".into()))?;
        Ok(t.to_string())
      })
      .collect()
  }
  pub fn load_cli_env_with_reader(reader: &dyn FileReader, penv: &BTreeMap<String, String>, opts: &EnvLoadOptions) -> Result<CliEnvResult, EnvError> {
    let mode = resolve_effective_mode(opts, penv);
    if opts.no_env {
      let sources = penv.keys().map(|k| (k.clone(), EnvValueSource::ProcessEnv)).collect();
      return Ok(CliEnvResult { loaded: LoadedEnv { env: EnvMap::new(penv.clone()), sources, ..LoadedEnv::default() }, disabled: true, mode });
    }
    let cfg = EnvConfig { mode: opts.mode.clone(), env_file_path: opts.env_files.clone(), ..EnvConfig::default() };
    let files = resolve_cli_env_files(opts, penv)?;
    Ok(CliEnvResult { loaded: load_env_from_files(reader, penv, &files, !opts.env_files.is_empty(), &cfg)?, disabled: false, mode })
  }
  pub fn load_cli_env_for_config(config_path: &str, opts: &EnvLoadOptions, penv: Option<&BTreeMap<String, String>>) -> Result<CliEnvResult, EnvError> {
    let env = penv.map_or_else(|| Cow::Owned(std::env::vars().collect()), Cow::Borrowed);
    let base_dir =
      cordis_fs::non_empty_parent(std::path::Path::new(config_path)).map_or_else(|| std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from(".")), std::path::Path::to_path_buf);
    if !opts.env_files.is_empty() { load_cli_env_with_reader(&ExplicitCliEnvReader(base_dir), &env, opts) } else { load_cli_env_with_reader(&FsFileReader::new(base_dir), &env, opts) }
  }
  impl FileReader for FsFileReader {
    fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
      ensure(!path.as_bytes().contains(&0), || EnvError::PermissionDenied(format!("{path}: path contains NUL byte")))?;
      let rel = std::path::Path::new(path);
      ensure(!has_traversal_or_abs(rel), || EnvError::PermissionDenied(format!("{path}: path escapes base directory")))?;
      let full = self.base_dir.join(rel);
      let owned;
      let anchor = match &self.anchor {
        Some(dir) => dir.as_ref(),
        None => {
          owned = open_dir_leaf_nofollow(&self.base_dir).map_err(|e| map_env_io(&e, &full))?;
          &owned
        }
      };
      read_bounded_string_in_dir(anchor, rel, &full, DEFAULT_MAX_ENV_FILE_BYTES)
        .map_err(|e| if is_symlink_io_error(&e, anchor, rel) { EnvError::PermissionDenied(format!("{}: symlink rejected", full.display())) } else { map_env_io(&e, &full) })
    }
  }
  struct ExplicitCliEnvReader(std::path::PathBuf);
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use rt_fs::*;
#[cfg(feature = "runtime")]
mod rt_common {
  use super::*;
  pub fn is_dangerous_env_key(key: &str) -> bool {
    let t = key.trim();
    let false = (key.bytes().any(|b| b == b'=' || b == 0) || t.is_empty()) else { return true };
    let tb = t.as_bytes();
    let (mut buf, n) = ([0u8; 32], tb.len().min(32));
    buf[..n].iter_mut().zip(&tb[..n]).for_each(|(d, s)| *d = s.to_ascii_uppercase());
    let up = &buf[..n];
    const CARGO_PFX: &[&[u8]] = &[b"BUILD_", b"TARGET_", b"ENV_", b"REGISTRIES_", b"HTTP_", b"NET_", b"ALIAS_", b"PROFILE_", b"UNSTABLE_", b"CONFIG_", b"INSTALL_"];
    let false = (match up[0] {
      b'L' => up.starts_with(b"LD_"),
      b'D' => up.starts_with(b"DYLD_"),
      b'R' => up.starts_with(b"RUSTC") || up.starts_with(b"RUSTDOC"),
      b'C' => up.strip_prefix(b"CARGO_").is_some_and(|r| CARGO_PFX.iter().any(|p| r.starts_with(p))),
      _ => false,
    }) else {
      return true;
    };
    let false = (tb.len() > 32 || !t.is_ascii()) else { return false };
    const EXACT: &[&[u8]] = &[
      b"PATH", b"IFS", b"ENV", b"BASH_ENV", b"ZDOTDIR", b"GCONV_PATH", b"LOCPATH", b"HOSTALIASES", b"RESOLV_HOST_CONF", b"TMPDIR", b"WASI_SDK_PATH", b"RUSTFLAGS", b"RUSTUP_TOOLCHAIN", b"CARGO",
      b"CARGO_ENCODED_RUSTFLAGS", b"CARGO_HOME", b"SSL_CERT_FILE", b"SSL_CERT_DIR", b"CURL_CA_BUNDLE", b"REQUESTS_CA_BUNDLE", b"NODE_EXTRA_CA_CERTS", b"PYTHONPATH", b"PYTHONSTARTUP",
      b"PYTHONUSERBASE", b"NODE_OPTIONS", b"NODE_PATH", b"GOFLAGS", b"GOENV", b"GOPATH", b"GOCACHE", b"CC", b"CXX",
    ];
    EXACT.contains(&up)
  }
  pub fn extra_env_pairs(loaded: &LoadedEnv) -> Vec<(String, String)> {
    loaded
      .file_keys
      .iter()
      .filter_map(|k| if is_dangerous_env_key(k) { (eprintln!("cordis warning: ignoring dangerous .env key `{k}`"), None).1 } else { loaded.env.get(k).map(|v| (k.clone(), v.to_string())) })
      .collect()
  }
  pub fn format_env_parse_warning(d: &EnvParseDiagnostic) -> String {
    let loc = d.file.as_deref().map_or_else(|| format!("at line {}", d.line), |f| format!("in {f}:{}", d.line));
    format!("cordis warning: .env parse issue {loc} ({}): {}", d.kind, d.message)
  }
  pub fn report_env_parse_warnings(diagnostics: &[EnvParseDiagnostic]) {
    diagnostics.iter().for_each(|d| eprintln!("{}", format_env_parse_warning(d)));
  }
}
#[cfg(feature = "runtime")]
pub use rt_common::*;
