use super::{DEFAULT_OCI_REGISTRY, MAX_DOCKER_CONFIG_BYTES, RegistryCredentials, normalize_registry_key, validate_registry_host};
use base64::Engine as _;
use cordis_fs::{create_dir_all_nofollow, non_empty_parent, read_bounded_string, write_file_atomic_nofollow};
use cordis_integrity::FxHashMap;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt as _;

const CREDENTIAL_HELPER_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CREDENTIAL_HELPER_OUTPUT_BYTES: usize = 64 * 1024;
const DOCKER_HUB_LEGACY_KEY: &str = "https://index.docker.io/v1/";

pub fn default_docker_config_path() -> Option<PathBuf> {
  if let Ok(dir) = std::env::var("DOCKER_CONFIG")
    && !dir.trim().is_empty()
  {
    return Some(PathBuf::from(dir).join("config.json"));
  }
  if let Ok(home) = std::env::var("HOME")
    && !home.trim().is_empty()
  {
    return Some(PathBuf::from(home).join(".docker/config.json"));
  }
  None
}

pub fn normalize_registry_server(raw: Option<&str>) -> Result<String, String> {
  let Some(raw) = raw else {
    return Ok(DEFAULT_OCI_REGISTRY.to_owned());
  };
  let lower_owned = raw.trim().to_ascii_lowercase();
  let mut s = lower_owned.as_str();
  if s.is_empty() {
    return Err("OCI registry server cannot be empty".to_owned());
  }
  for prefix in ["https://", "http://"] {
    if let Some(rest) = s.strip_prefix(prefix) {
      s = rest;
      break;
    }
  }
  s = s.trim_end_matches('/');
  if let Some(host) = s.strip_suffix("/v1").or_else(|| s.strip_suffix("/v2"))
    && matches!(host, "index.docker.io" | "docker.io" | "registry.hub.docker.com")
  {
    s = host;
  }
  validate_registry_host(s).map_err(|e| format!("invalid OCI registry server `{raw}`: {e}"))?;
  Ok(if matches!(s, "docker.io" | "index.docker.io" | "registry.hub.docker.com") { DEFAULT_OCI_REGISTRY.to_owned() } else { s.to_owned() })
}

pub fn validate_credential_helper_name(name: &str) -> Result<&str, String> {
  let b = name.as_bytes();
  if b.is_empty() || b.len() > 128 || !b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')) {
    return Err(format!("invalid Docker credential helper name `{name}`: expected non-empty ASCII alphanumeric, `-`, or `_`"));
  }
  Ok(name)
}

#[derive(Debug, Default)]
struct DockerCredentialConfig {
  creds_store: Option<String>,
  cred_helpers: FxHashMap<String, (String, String)>,
  auths: FxHashMap<String, RegistryCredentials>,
  auth_keys: FxHashMap<String, Vec<String>>,
}

enum HelperSelection<'a> {
  Helper(&'a str, Option<&'a str>),
  Disabled,
  None,
}

impl DockerCredentialConfig {
  fn select_helper(&self, normalized_key: &str) -> HelperSelection<'_> {
    if let Some((raw_key, helper)) = self.cred_helpers.get(normalized_key) {
      if helper.is_empty() {
        return HelperSelection::Disabled;
      }
      return HelperSelection::Helper(helper.as_str(), Some(raw_key.as_str()));
    }
    if let Some(ref store) = self.creds_store {
      return HelperSelection::Helper(store.as_str(), None);
    }
    HelperSelection::None
  }
}

fn read_docker_config_object(path: &Path) -> Result<Map<String, Value>, String> {
  let raw = match read_bounded_string(path, MAX_DOCKER_CONFIG_BYTES) {
    Ok(s) => s,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Map::new()),
    Err(e) => return Err(format!("failed to read Docker config `{}`: {e}", path.display())),
  };
  if raw.trim().is_empty() {
    return Ok(Map::new());
  }
  let val: Value = serde_json::from_str(&raw).map_err(|e| format!("invalid Docker config JSON in `{}`: {e}", path.display()))?;
  val.as_object().cloned().ok_or_else(|| format!("invalid Docker config `{}`: top-level JSON value must be an object", path.display()))
}

fn parse_docker_config_map(root: &Map<String, Value>) -> DockerCredentialConfig {
  let mut cfg = DockerCredentialConfig::default();
  if let Some(store) = root.get("credsStore").and_then(Value::as_str)
    && !store.is_empty()
  {
    cfg.creds_store = Some(store.to_owned());
  }
  if let Some(helpers) = root.get("credHelpers").and_then(Value::as_object) {
    for (host, val) in helpers {
      if let Some(helper) = val.as_str() {
        cfg.cred_helpers.insert(normalize_registry_key(host), (host.clone(), helper.to_owned()));
      }
    }
  }
  if let Some(auths) = root.get("auths").and_then(Value::as_object) {
    for (host, entry) in auths {
      let norm = normalize_registry_key(host);
      let keys = cfg.auth_keys.entry(norm.clone()).or_default();
      if !keys.iter().any(|k| k == host) {
        keys.push(host.clone());
      }
      if let Some(auth_b64) = entry.get("auth").and_then(Value::as_str).filter(|s| !s.trim().is_empty())
        && let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(auth_b64.trim())
        && let Ok(pair) = String::from_utf8(decoded)
        && let Some((u, p)) = pair.split_once(':')
      {
        cfg.auths.insert(norm, RegistryCredentials { username: u.to_owned(), password: p.to_owned() });
      } else if let Some(tok) = entry.get("identitytoken").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
        cfg.auths.entry(norm).or_insert_with(|| RegistryCredentials { username: String::new(), password: tok.to_owned() });
      }
    }
  }
  cfg
}

fn load_docker_credential_config(path: Option<&Path>) -> DockerCredentialConfig {
  let Some(config_path) = path.map(Path::to_path_buf).or_else(default_docker_config_path) else {
    return DockerCredentialConfig::default();
  };
  let Ok(root) = read_docker_config_object(&config_path) else {
    return DockerCredentialConfig::default();
  };
  parse_docker_config_map(&root)
}

pub fn load_docker_auth_map(path: Option<&Path>) -> FxHashMap<String, RegistryCredentials> {
  load_docker_credential_config(path).auths
}

#[derive(Serialize)]
struct HelperStorePayload<'a> {
  #[serde(rename = "ServerURL")]
  server_url: &'a str,
  #[serde(rename = "Username")]
  username: &'a str,
  #[serde(rename = "Secret")]
  secret: &'a str,
}

#[derive(Deserialize)]
struct HelperGetResponse {
  #[serde(rename = "Username", default)]
  username: String,
  #[serde(rename = "Secret", default)]
  secret: String,
}

fn is_helper_not_found_output(stdout: &[u8], stderr: &[u8]) -> bool {
  let check = |bytes: &[u8]| {
    let text = String::from_utf8_lossy(bytes).to_ascii_lowercase();
    text.contains("credentials not found") || text.contains("not found in native keychain")
  };
  check(stderr) || check(stdout)
}

async fn run_credential_helper(helper: &str, action: &str, stdin_bytes: &[u8]) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>), String> {
  let helper = validate_credential_helper_name(helper)?;
  let prog = format!("docker-credential-{helper}");
  let mut cmd = tokio::process::Command::new(&prog);
  cmd.arg(action).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
  let mut child = cmd.spawn().map_err(|e| format!("failed to spawn `{prog}`: {e}"))?;
  let mut stdin = child.stdin.take().ok_or_else(|| format!("spawn `{prog}`: missing stdin pipe"))?;
  let stdout = child.stdout.take().ok_or_else(|| format!("spawn `{prog}`: missing stdout pipe"))?;
  let stderr = child.stderr.take().ok_or_else(|| format!("spawn `{prog}`: missing stderr pipe"))?;

  let fut = async {
    let write_fut = async {
      let _ = stdin.write_all(stdin_bytes).await;
      let _ = stdin.shutdown().await;
      drop(stdin);
    };
    let ((), out_res, err_res, wait_res) =
      tokio::join!(write_fut, crate::read_stream_bounded_raw(stdout, MAX_CREDENTIAL_HELPER_OUTPUT_BYTES), crate::read_stream_bounded_raw(stderr, MAX_CREDENTIAL_HELPER_OUTPUT_BYTES), child.wait());
    Ok::<_, std::io::Error>((wait_res?, out_res?, err_res?))
  };
  match tokio::time::timeout(CREDENTIAL_HELPER_TIMEOUT, fut).await {
    Ok(res) => res.map_err(|e| format!("failed running `{prog} {action}`: {e}")),
    Err(_) => {
      let _ = child.kill().await;
      let _ = child.wait().await;
      Err(format!("credential helper `{prog} {action}` timed out after {}ms", CREDENTIAL_HELPER_TIMEOUT.as_millis()))
    }
  }
}

async fn helper_get_one(helper: &str, server_key: &str) -> Result<Option<RegistryCredentials>, String> {
  let (status, stdout, stderr) = run_credential_helper(helper, "get", server_key.as_bytes()).await?;
  if !status.success() {
    if is_helper_not_found_output(&stdout, &stderr) {
      return Ok(None);
    }
    let code = status.code().map_or_else(|| "signal".to_owned(), |c| c.to_string());
    return Err(format!("credential helper `docker-credential-{helper} get` failed with exit code {code}"));
  }
  let parsed: HelperGetResponse = serde_json::from_slice(&stdout).map_err(|e| format!("invalid JSON from `docker-credential-{helper} get`: {e}"))?;
  if parsed.username.is_empty() && parsed.secret.is_empty() {
    return Ok(None);
  }
  Ok(Some(RegistryCredentials { username: parsed.username, password: parsed.secret }))
}

async fn helper_get(helper: &str, normalized_server: &str, raw_config_key: Option<&str>, extra_keys: &[String]) -> Result<Option<RegistryCredentials>, String> {
  let mut tried = Vec::with_capacity(2 + extra_keys.len());
  let mut candidates: Vec<&str> = Vec::with_capacity(3 + extra_keys.len());
  candidates.push(normalized_server);
  if let Some(raw_key) = raw_config_key {
    candidates.push(raw_key);
  }
  for k in extra_keys {
    candidates.push(k.as_str());
  }
  if normalized_server == DEFAULT_OCI_REGISTRY {
    candidates.push(DOCKER_HUB_LEGACY_KEY);
  }
  for cand in candidates {
    if tried.contains(&cand) {
      continue;
    }
    tried.push(cand);
    if let Some(creds) = helper_get_one(helper, cand).await? {
      return Ok(Some(creds));
    }
  }
  Ok(None)
}

async fn helper_store(helper: &str, server: &str, username: &str, secret: &str) -> Result<(), String> {
  let payload = serde_json::to_vec(&HelperStorePayload { server_url: server, username, secret }).map_err(|e| format!("failed to serialize credential helper payload: {e}"))?;
  let (status, _stdout, _stderr) = run_credential_helper(helper, "store", &payload).await?;
  if !status.success() {
    let code = status.code().map_or_else(|| "signal".to_owned(), |c| c.to_string());
    return Err(format!("credential helper `docker-credential-{helper} store` failed with exit code {code}"));
  }
  Ok(())
}

async fn helper_erase(helper: &str, server: &str) -> Result<(), String> {
  let (status, stdout, stderr) = run_credential_helper(helper, "erase", server.as_bytes()).await?;
  if !status.success() && !is_helper_not_found_output(&stdout, &stderr) {
    let code = status.code().map_or_else(|| "signal".to_owned(), |c| c.to_string());
    return Err(format!("credential helper `docker-credential-{helper} erase` failed with exit code {code}"));
  }
  Ok(())
}

/// Resolves stored credentials in precedence order: `credHelpers` -> `credsStore` -> `auths`.
pub(super) async fn resolve_stored_credentials(registry: &str, config_path: Option<&Path>) -> Result<Option<RegistryCredentials>, String> {
  let key = normalize_registry_key(registry);
  let cfg_path_owned = config_path.map(Path::to_path_buf);
  let cfg = crate::blocking(move || Ok(load_docker_credential_config(cfg_path_owned.as_deref())), |e| format!("Docker config read task failed: {e}")).await?;
  match cfg.select_helper(&key) {
    HelperSelection::Helper(helper, raw_key) => {
      let extra = cfg.auth_keys.get(&key).map_or(&[][..], Vec::as_slice);
      if let Some(creds) = helper_get(helper, &key, raw_key, extra).await? {
        return Ok(Some(creds));
      }
    }
    HelperSelection::Disabled | HelperSelection::None => {}
  }
  Ok(cfg.auths.get(&key).cloned())
}

pub(super) enum StoredCredentialTarget {
  Helper(String),
  ConfigFile(PathBuf),
}

fn write_docker_config_atomic(config_path: &Path, root: &Map<String, Value>) -> Result<(), String> {
  if let Some(parent) = non_empty_parent(config_path) {
    create_dir_all_nofollow(parent, Some(0o700)).map_err(|e| format!("failed to create Docker config directory `{}`: {e}", parent.display()))?;
  }
  let mut bytes = serde_json::to_vec_pretty(root).map_err(|e| format!("failed to serialize Docker config JSON: {e}"))?;
  bytes.push(b'\n');
  write_file_atomic_nofollow(config_path, &bytes, 0o600, "docker config", true).map_err(|e| format!("failed to write Docker config `{}`: {e}", config_path.display()))
}

pub(super) async fn store_credentials(server: &str, username: &str, secret: &str, config_path: Option<&Path>) -> Result<StoredCredentialTarget, String> {
  let config_path =
    config_path.map(Path::to_path_buf).or_else(default_docker_config_path).ok_or_else(|| "cannot determine Docker config path (neither `DOCKER_CONFIG` nor `HOME` is set)".to_owned())?;
  let path_for_read = config_path.clone();
  let mut root = crate::blocking(move || read_docker_config_object(&path_for_read), |e| format!("Docker config read task failed: {e}")).await?;
  let cfg = parse_docker_config_map(&root);
  let existing_auth_key = root.get("auths").and_then(Value::as_object).and_then(|auths| auths.keys().find(|k| normalize_registry_key(k) == server).cloned());
  let default_key = || if server == DEFAULT_OCI_REGISTRY { DOCKER_HUB_LEGACY_KEY.to_owned() } else { server.to_owned() };
  if let HelperSelection::Helper(helper, raw_key) = cfg.select_helper(server) {
    let store_key = raw_key.map(str::to_owned).or_else(|| existing_auth_key.clone()).unwrap_or_else(default_key);
    helper_store(helper, &store_key, username, secret).await?;
    // Scrub any stale plaintext credentials in `auths` for this registry while preserving an empty
    // `{}` entry under the configured key for Docker CLI interoperability.
    let mut config_dirty = false;
    if let Some(auths) = root.get_mut("auths").and_then(Value::as_object_mut) {
      let matching_keys: Vec<String> = auths.keys().filter(|k| normalize_registry_key(k) == server).cloned().collect();
      if !matching_keys.is_empty() {
        let had_plaintext_or_dups = matching_keys.len() > 1 || matching_keys.iter().any(|k| auths.get(k).and_then(Value::as_object).is_none_or(|obj| !obj.is_empty()));
        if had_plaintext_or_dups {
          let keep_key = existing_auth_key.unwrap_or(store_key);
          auths.retain(|k, _| normalize_registry_key(k) != server);
          auths.insert(keep_key, Value::Object(Map::new()));
          config_dirty = true;
        }
      }
    }
    if config_dirty {
      let path_for_write = config_path.clone();
      crate::blocking(move || write_docker_config_atomic(&path_for_write, &root), |e| format!("Docker config write task failed: {e}")).await?;
    }
    return Ok(StoredCredentialTarget::Helper(helper.to_owned()));
  }
  let target_key = existing_auth_key.unwrap_or_else(default_key);
  let auths_val = root.entry("auths".to_owned()).or_insert_with(|| Value::Object(Map::new()));
  let auths = auths_val.as_object_mut().ok_or_else(|| format!("invalid Docker config `{}`: `auths` must be a JSON object", config_path.display()))?;
  auths.retain(|k, _| normalize_registry_key(k) != server);
  let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{username}:{secret}"));
  let mut entry = Map::new();
  entry.insert("auth".to_owned(), Value::String(encoded));
  auths.insert(target_key, Value::Object(entry));
  let path_for_write = config_path.clone();
  crate::blocking(move || write_docker_config_atomic(&path_for_write, &root), |e| format!("Docker config write task failed: {e}")).await?;
  Ok(StoredCredentialTarget::ConfigFile(config_path))
}

pub(super) struct EraseCredentialsResult {
  pub helper: Option<String>,
  pub removed_from_config: bool,
}

pub(super) async fn erase_credentials(server: &str, config_path: Option<&Path>) -> Result<EraseCredentialsResult, String> {
  let Some(config_path) = config_path.map(Path::to_path_buf).or_else(default_docker_config_path) else {
    return Ok(EraseCredentialsResult { helper: None, removed_from_config: false });
  };
  let path_for_read = config_path.clone();
  let mut root = crate::blocking(move || read_docker_config_object(&path_for_read), |e| format!("Docker config read task failed: {e}")).await?;
  let cfg = parse_docker_config_map(&root);
  let helper_used = if let HelperSelection::Helper(helper, raw_key) = cfg.select_helper(server) {
    let mut erased = Vec::new();
    let mut keys: Vec<&str> = vec![server];
    if let Some(raw_key) = raw_key {
      keys.push(raw_key);
    }
    if let Some(extra) = cfg.auth_keys.get(server) {
      keys.extend(extra.iter().map(String::as_str));
    }
    if server == DEFAULT_OCI_REGISTRY {
      keys.push(DOCKER_HUB_LEGACY_KEY);
    }
    for k in keys {
      if !erased.contains(&k) {
        erased.push(k);
        helper_erase(helper, k).await?;
      }
    }
    Some(helper.to_owned())
  } else {
    None
  };
  let mut removed_from_config = false;
  if let Some(auths) = root.get_mut("auths").and_then(Value::as_object_mut) {
    let before = auths.len();
    auths.retain(|k, _| normalize_registry_key(k) != server);
    removed_from_config = auths.len() < before;
  }
  if removed_from_config {
    let path_for_write = config_path.clone();
    crate::blocking(move || write_docker_config_atomic(&path_for_write, &root), |e| format!("Docker config write task failed: {e}")).await?;
  }
  Ok(EraseCredentialsResult { helper: helper_used, removed_from_config })
}
