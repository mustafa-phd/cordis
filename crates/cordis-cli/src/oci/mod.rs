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

/// Pure-Rust FIPS 180-4 SHA-256 (zero external crates, `#![forbid(unsafe_code)]`)
/// using a 16-word rolling schedule and 8-way unrolled rounds to eliminate
/// runtime indexing/bounds checks and register-shuffle copies.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
  const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];
  #[inline(always)]
  fn compress(h: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (dst, src) in w[..16].iter_mut().zip(block.as_chunks::<4>().0) {
      *dst = u32::from_be_bytes(*src);
    }
    for i in 16..64 {
      let w15 = w[i - 15];
      let w2 = w[i - 2];
      let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
      let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
      w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    macro_rules! round {
      ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $i:expr) => {{
        let s1 = $e.rotate_right(6) ^ $e.rotate_right(11) ^ $e.rotate_right(25);
        let ch = $g ^ ($e & ($f ^ $g));
        let t1 = $h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[$i]).wrapping_add(w[$i]);
        let s0 = $a.rotate_right(2) ^ $a.rotate_right(13) ^ $a.rotate_right(22);
        let maj = ($a & ($b | $c)) | ($b & $c);
        $d = $d.wrapping_add(t1);
        $h = t1.wrapping_add(s0).wrapping_add(maj);
      }};
    }
    let mut i = 0;
    while i < 64 {
      round!(a, b, c, d, e, f, g, hh, i);
      round!(hh, a, b, c, d, e, f, g, i + 1);
      round!(g, hh, a, b, c, d, e, f, i + 2);
      round!(f, g, hh, a, b, c, d, e, i + 3);
      round!(e, f, g, hh, a, b, c, d, i + 4);
      round!(d, e, f, g, hh, a, b, c, i + 5);
      round!(c, d, e, f, g, hh, a, b, i + 6);
      round!(b, c, d, e, f, g, hh, a, i + 7);
      i += 8;
    }
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
  }
  let mut h: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  let bit_len = (data.len() as u64).wrapping_mul(8);
  let (blocks, rem) = data.as_chunks::<64>();
  for block in blocks {
    compress(&mut h, block);
  }
  let mut pad = [0u8; 64];
  pad[..rem.len()].copy_from_slice(rem);
  pad[rem.len()] = 0x80;
  if rem.len() >= 56 {
    compress(&mut h, &pad);
    pad = [0u8; 64];
  }
  pad[56..64].copy_from_slice(&bit_len.to_be_bytes());
  compress(&mut h, &pad);
  let mut out = [0u8; 32];
  for (dst, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(h) {
    *dst = word.to_be_bytes();
  }
  out
}

pub fn sha256_digest(data: &[u8]) -> String {
  format!("sha256:{}", encode_hex_lower(&sha256_bytes(data)))
}
