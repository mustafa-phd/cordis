mod client;

pub use client::{OciPullOutput, OciPushOutput, run_oci, run_oci_pull, run_oci_push};

use base64::Engine as _;
use cordis_integrity::{FxHashMap, encode_hex_lower};
use std::path::{Path, PathBuf};

pub const OCI_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
pub const OCI_EMPTY_CONFIG_MEDIA_TYPE: &str = "application/vnd.oci.empty.v1+json";
pub const OCI_WASM_LAYER_MEDIA_TYPE: &str = "application/wasm";
pub const OCI_SIG_LAYER_MEDIA_TYPE: &str = "application/vnd.cordis.wasm.sig.v1+ml-dsa-65";
pub const OCI_MANIFEST_LAYER_MEDIA_TYPE: &str = "application/vnd.cordis.wasm.manifest.v1+postcard";
pub const OCI_PROVENANCE_LAYER_MEDIA_TYPE: &str = "application/vnd.in-toto+json";
pub const OCI_EMPTY_CONFIG_BYTES: &[u8] = b"{}";
pub const DEFAULT_OCI_REGISTRY: &str = "registry-1.docker.io";
const MAX_DOCKER_CONFIG_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciReference {
  pub registry: String,
  pub repository: String,
  pub tag: Option<String>,
  pub digest: Option<String>,
}

impl OciReference {
  /// Parses `[registry/]repository[:tag][@sha256:<64-hex>]` without regexes.
  pub fn parse(raw: &str) -> Result<Self, String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 1024 || s.bytes().any(|b| b <= b' ' || b == 0x7f) {
      return Err(format!("invalid OCI reference `{raw}`: empty or contains whitespace/control characters"));
    }
    let (name_and_tag, digest) = match s.split_once('@') {
      Some((left, dig)) => {
        validate_sha256_digest(dig).map_err(|e| format!("invalid OCI reference `{raw}`: {e}"))?;
        (left, Some(dig.to_owned()))
      }
      None => (s, None),
    };
    if name_and_tag.is_empty() {
      return Err(format!("invalid OCI reference `{raw}`: missing repository"));
    }
    let last_slash = name_and_tag.rfind('/');
    let (name_part, tag) = match name_and_tag.rfind(':') {
      Some(colon) if last_slash.is_none_or(|sl| colon > sl) => {
        let t = &name_and_tag[colon + 1..];
        if t.is_empty() || t.len() > 128 || !is_valid_tag(t) {
          return Err(format!("invalid OCI reference `{raw}`: invalid tag `{t}`"));
        }
        (&name_and_tag[..colon], Some(t.to_owned()))
      }
      _ => (name_and_tag, None),
    };
    let (registry, repository) = match name_part.split_once('/') {
      Some((first, rest)) if is_registry_host(first) => (first.to_ascii_lowercase(), rest.to_owned()),
      Some(_) => (DEFAULT_OCI_REGISTRY.to_owned(), name_part.to_owned()),
      None => (DEFAULT_OCI_REGISTRY.to_owned(), format!("library/{name_part}")),
    };
    validate_registry_host(&registry).map_err(|e| format!("invalid OCI reference `{raw}`: {e}"))?;
    validate_repository(&repository).map_err(|e| format!("invalid OCI reference `{raw}`: {e}"))?;
    let tag = if digest.is_none() && tag.is_none() { Some("latest".to_owned()) } else { tag };
    Ok(Self { registry, repository, tag, digest })
  }

  pub fn manifest_ref(&self) -> &str {
    self.digest.as_deref().or(self.tag.as_deref()).unwrap_or("latest")
  }

  pub fn default_wasm_filename(&self) -> String {
    let leaf = self.repository.rsplit('/').next().unwrap_or("plugin");
    if leaf.ends_with(".wasm") { leaf.to_owned() } else { format!("{leaf}.wasm") }
  }
}

fn is_registry_host(seg: &str) -> bool {
  seg.eq_ignore_ascii_case("localhost") || seg.contains('.') || seg.contains(':')
}

fn is_valid_tag(tag: &str) -> bool {
  let b = tag.as_bytes();
  !b.is_empty() && b[0].is_ascii_alphanumeric() && b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
}

fn validate_registry_host(host: &str) -> Result<(), String> {
  if host.is_empty() || host.contains("..") || host.contains(['/', '\\', '?', '#']) {
    return Err(format!("invalid registry host `{host}`"));
  }
  if !host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']')) {
    return Err(format!("invalid registry host `{host}`"));
  }
  Ok(())
}

fn validate_repository(repo: &str) -> Result<(), String> {
  if repo.is_empty() || repo.starts_with('/') || repo.ends_with('/') {
    return Err(format!("invalid repository `{repo}`"));
  }
  for seg in repo.split('/') {
    if seg.is_empty() || seg == "." || seg == ".." || !seg.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')) {
      return Err(format!("invalid repository segment `{seg}` in `{repo}`"));
    }
  }
  Ok(())
}

pub fn validate_sha256_digest(digest: &str) -> Result<&str, String> {
  let Some(hex) = digest.strip_prefix("sha256:") else {
    return Err(format!("unsupported digest `{digest}` (expected `sha256:<64-hex>`)"));
  };
  if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
    return Err(format!("invalid sha256 hex digest `{digest}`"));
  }
  Ok(hex)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthChallenge {
  Bearer { realm: String, service: Option<String>, scope: Option<String> },
  Basic { realm: Option<String> },
}

/// Zero-regex parser for `WWW-Authenticate` Bearer/Basic headers.
pub fn parse_www_authenticate(header: &str) -> Option<AuthChallenge> {
  let s = header.trim();
  let (scheme, rest) = match s.find(|c: char| c.is_ascii_whitespace()) {
    Some(idx) => (&s[..idx], s[idx..].trim()),
    None => (s, ""),
  };
  let params = parse_auth_params(rest);
  if scheme.eq_ignore_ascii_case("bearer") {
    let realm = params.get("realm")?.clone();
    Some(AuthChallenge::Bearer { realm, service: params.get("service").cloned(), scope: params.get("scope").cloned() })
  } else if scheme.eq_ignore_ascii_case("basic") {
    Some(AuthChallenge::Basic { realm: params.get("realm").cloned() })
  } else {
    None
  }
}

fn parse_auth_params(input: &str) -> FxHashMap<String, String> {
  let mut out = FxHashMap::default();
  let bytes = input.as_bytes();
  let mut i = 0;
  while i < bytes.len() {
    while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
      i += 1;
    }
    let key_start = i;
    while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' && !bytes[i].is_ascii_whitespace() {
      i += 1;
    }
    if i >= bytes.len() || bytes[i] != b'=' {
      while i < bytes.len() && bytes[i] != b',' {
        i += 1;
      }
      continue;
    }
    let key = input[key_start..i].to_ascii_lowercase();
    i += 1; // skip '='
    if i < bytes.len() && bytes[i] == b'"' {
      i += 1;
      let mut val = String::new();
      while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
          val.push(bytes[i + 1] as char);
          i += 2;
        } else if bytes[i] == b'"' {
          i += 1;
          break;
        } else {
          val.push(bytes[i] as char);
          i += 1;
        }
      }
      out.insert(key, val);
    } else {
      let val_start = i;
      while i < bytes.len() && bytes[i] != b',' && !bytes[i].is_ascii_whitespace() {
        i += 1;
      }
      out.insert(key, input[val_start..i].to_owned());
    }
  }
  out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryCredentials {
  pub username: String,
  pub password: String,
}

pub fn normalize_registry_key(raw: &str) -> String {
  let mut s = raw.trim();
  for prefix in ["https://", "http://"] {
    if let Some(rest) = s.strip_prefix(prefix) {
      s = rest;
    }
  }
  if let Some((host, _)) = s.split_once('/') {
    s = host;
  }
  let lower = s.to_ascii_lowercase();
  if matches!(lower.as_str(), "index.docker.io" | "docker.io") { DEFAULT_OCI_REGISTRY.to_owned() } else { lower }
}

pub fn load_docker_auth_map(path: Option<&Path>) -> FxHashMap<String, RegistryCredentials> {
  let mut map = FxHashMap::default();
  let config_path = match path {
    Some(p) => p.to_path_buf(),
    None => {
      if let Ok(dir) = std::env::var("DOCKER_CONFIG")
        && !dir.trim().is_empty()
      {
        PathBuf::from(dir).join("config.json")
      } else if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
      {
        PathBuf::from(home).join(".docker/config.json")
      } else {
        return map;
      }
    }
  };
  let Ok(raw) = cordis_fs::read_bounded_string(&config_path, MAX_DOCKER_CONFIG_BYTES) else {
    return map;
  };
  #[derive(serde::Deserialize)]
  struct DockerAuthEntry {
    auth: Option<String>,
  }
  #[derive(serde::Deserialize)]
  struct DockerConfigFile {
    #[serde(default)]
    auths: FxHashMap<String, DockerAuthEntry>,
  }
  let Ok(cfg) = serde_json::from_str::<DockerConfigFile>(&raw) else {
    return map;
  };
  for (host, entry) in cfg.auths {
    if let Some(auth_b64) = entry.auth.as_deref()
      && let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(auth_b64.trim())
      && let Ok(pair) = String::from_utf8(decoded)
      && let Some((u, p)) = pair.split_once(':')
    {
      map.insert(normalize_registry_key(&host), RegistryCredentials { username: u.to_owned(), password: p.to_owned() });
    }
  }
  map
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
  cordis_integrity::sha256_bytes(data)
}

pub fn sha256_digest(data: &[u8]) -> String {
  format!("sha256:{}", encode_hex_lower(&sha256_bytes(data)))
}
