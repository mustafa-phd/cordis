use super::{
  AuthChallenge, OCI_EMPTY_CONFIG_BYTES, OCI_EMPTY_CONFIG_MEDIA_TYPE, OCI_MANIFEST_LAYER_MEDIA_TYPE, OCI_MANIFEST_MEDIA_TYPE, OCI_PROVENANCE_LAYER_MEDIA_TYPE, OCI_SIG_LAYER_MEDIA_TYPE,
  OCI_WASM_LAYER_MEDIA_TYPE, OciReference, RegistryCredentials, load_docker_auth_map, normalize_registry_key, parse_www_authenticate, sha256_digest, validate_sha256_digest,
};
use crate::cli::{OciAction, OciPullOptions, OciPushOptions};
use crate::commands::CommandOutput;
use crate::runtime::build_runtime_trust_store;
use crate::signing::write_file_atomic;
use crate::wasm_host::{ManifestCheckMode, verify_wasm_bundle_envelope};
use crate::{MAX_MANIFEST_FILE_BYTES, MAX_SIGNATURE_FILE_BYTES, MAX_WASM_FILE_BYTES};
use base64::Engine as _;
use cordis_core::Context;
use cordis_fs::{create_dir_all_nofollow, non_empty_parent, read_bounded_bytes, resolve_relative_path};
use cordis_http::{Http, HttpConfig, HttpResponse, HttpTlsConfig, RedirectMode};
use cordis_package_wasm::manifest::sidecar_io::{decode_bundle_envelope, decode_optional_sidecar};
use cordis_package_wasm::{MAX_DSSE_ENVELOPE_BYTES, validate_wasm_component_header, wasm_provenance_sidecar_path, wasm_signature_sidecar_path};
fn oci_manifest_sidecar_path(wasm_path: &Path) -> PathBuf {
  PathBuf::from(format!("{}.postcard", wasm_path.display()))
}
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use url::Url;

const MAX_OCI_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
const MAX_CA_CERT_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OciDescriptor {
  #[serde(rename = "mediaType")]
  media_type: String,
  digest: String,
  size: u64,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  annotations: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OciManifest {
  #[serde(rename = "schemaVersion")]
  schema_version: u32,
  #[serde(rename = "mediaType", default, skip_serializing_if = "Option::is_none")]
  media_type: Option<String>,
  config: OciDescriptor,
  layers: Vec<OciDescriptor>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  annotations: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OciPushOutput {
  pub reference: String,
  pub digest: String,
  pub manifest_bytes: usize,
  pub wasm_digest: String,
  pub wasm_bytes: usize,
  pub layers_uploaded: usize,
  pub sidecars: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OciPullOutput {
  pub reference: String,
  pub digest: String,
  pub wasm_path: PathBuf,
  pub wasm_digest: String,
  pub wasm_bytes: usize,
  pub cache_hits: usize,
  pub verified: bool,
  pub sidecars: Vec<PathBuf>,
}

struct OciClient {
  ctx: Context,
  http: Http,
  base_url: Url,
  creds: Option<RegistryCredentials>,
  static_token: Option<String>,
  cached_bearer: Option<String>,
}

impl OciClient {
  fn new(registry: &str, insecure_http: bool, ca_cert: Option<&Path>, creds: Option<RegistryCredentials>, static_token: Option<String>) -> Result<Self, String> {
    let scheme = if insecure_http { "http" } else { "https" };
    let base_url = Url::parse(&format!("{scheme}://{registry}/")).map_err(|e| format!("invalid registry URL `{registry}`: {e}"))?;
    let host_is_loopback = base_url.host_str().is_some_and(|h| h.eq_ignore_ascii_case("localhost") || h == "127.0.0.1" || h == "[::1]" || h == "::1");
    let mut cfg = HttpConfig::new().https_only(!insecure_http).allow_loopback(insecure_http || host_is_loopback).redirect(RedirectMode::Follow).max_redirects(10).max_body_bytes(MAX_WASM_FILE_BYTES);
    if let Some(ca_path) = ca_cert {
      let pem = read_bounded_bytes(ca_path, MAX_CA_CERT_BYTES).map_err(|e| format!("failed to read CA cert `{}`: {e}", ca_path.display()))?;
      cfg = cfg.tls(HttpTlsConfig::new().with_custom_ca_pem(pem));
    }
    let ctx = Context::new();
    let http = Http::register(&ctx, cfg).map_err(|e| format!("failed to initialize HTTP client: {e}"))?;
    Ok(Self { ctx, http, base_url, creds, static_token, cached_bearer: None })
  }

  async fn dispose(self) {
    let _ = self.ctx.fiber().dispose().await;
  }

  fn endpoint(&self, path: &str) -> Result<String, String> {
    self.base_url.join(path.trim_start_matches('/')).map(String::from).map_err(|e| format!("failed to build OCI URL `{path}`: {e}"))
  }

  fn current_auth_header(&self) -> Option<String> {
    if let Some(ref tok) = self.cached_bearer {
      return Some(format!("Bearer {tok}"));
    }
    if let Some(ref tok) = self.static_token {
      return Some(format!("Bearer {tok}"));
    }
    self.creds.as_ref().map(|c| {
      let raw = format!("{}:{}", c.username, c.password);
      format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(raw))
    })
  }

  async fn send_once(&self, method: &str, url: &str, headers: &[(&str, &str)], body: Option<&[u8]>, max_bytes: usize, auth: Option<&str>) -> Result<HttpResponse, String> {
    let mut req = self.http.request_builder(method, url).max_body_bytes(max_bytes);
    for &(k, v) in headers {
      req = req.header(k, v);
    }
    if let Some(a) = auth {
      req = req.header("authorization", a);
    }
    if let Some(b) = body {
      req = req.body(b.to_vec());
    }
    req.send().await.map_err(|e| format!("OCI {method} `{url}` failed: {e}"))
  }

  async fn send_authed(&mut self, method: &str, url: &str, headers: &[(&str, &str)], body: Option<&[u8]>, max_bytes: usize) -> Result<HttpResponse, String> {
    let auth = self.current_auth_header();
    let resp = self.send_once(method, url, headers, body, max_bytes, auth.as_deref()).await?;
    if resp.status != 401 {
      return Ok(resp);
    }
    let Some(www) = resp.headers.get("www-authenticate") else {
      return Ok(resp);
    };
    let Some(challenge) = parse_www_authenticate(www) else {
      return Ok(resp);
    };
    let retry_auth = match challenge {
      AuthChallenge::Bearer { realm, service, scope } => {
        let mut token_url = Url::parse(&realm).map_err(|e| format!("invalid Bearer realm `{realm}`: {e}"))?;
        {
          let mut qp = token_url.query_pairs_mut();
          if let Some(svc) = service.as_deref() {
            qp.append_pair("service", svc);
          }
          if let Some(sc) = scope.as_deref() {
            qp.append_pair("scope", sc);
          }
        }
        let basic = self.creds.as_ref().map(|c| {
          let raw = format!("{}:{}", c.username, c.password);
          format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(raw))
        });
        let tok_resp = self.send_once("GET", token_url.as_str(), &[("accept", "application/json")], None, MAX_OCI_MANIFEST_BYTES, basic.as_deref()).await?;
        if !tok_resp.is_success() {
          return Err(format!("OCI token exchange at `{realm}` failed with HTTP {}", tok_resp.status));
        }
        let tok_bytes = tok_resp.bytes().await.map_err(|e| format!("failed to read token response: {e}"))?;
        let tok_json: serde_json::Value = serde_json::from_slice(&tok_bytes).map_err(|e| format!("invalid token JSON: {e}"))?;
        let token = tok_json
          .get("token")
          .or_else(|| tok_json.get("access_token"))
          .and_then(serde_json::Value::as_str)
          .ok_or_else(|| "OCI token response missing `token` / `access_token`".to_owned())?
          .to_owned();
        self.cached_bearer = Some(token.clone());
        Some(format!("Bearer {token}"))
      }
      AuthChallenge::Basic { .. } => self.creds.as_ref().map(|c| {
        let raw = format!("{}:{}", c.username, c.password);
        format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(raw))
      }),
    };
    let Some(retry_auth) = retry_auth else {
      return Ok(resp);
    };
    self.send_once(method, url, headers, body, max_bytes, Some(&retry_auth)).await
  }

  async fn blob_exists(&mut self, repo: &str, digest: &str) -> Result<bool, String> {
    let url = self.endpoint(&format!("v2/{repo}/blobs/{digest}"))?;
    let resp = self.send_authed("HEAD", &url, &[], None, 64 * 1024).await?;
    Ok(resp.status == 200)
  }

  async fn upload_blob(&mut self, repo: &str, digest: &str, bytes: &[u8]) -> Result<bool, String> {
    if self.blob_exists(repo, digest).await? {
      return Ok(false);
    }
    let start_url = self.endpoint(&format!("v2/{repo}/blobs/uploads/"))?;
    let start_resp = self.send_authed("POST", &start_url, &[("content-length", "0")], Some(&[]), 64 * 1024).await?;
    if !matches!(start_resp.status, 201 | 202) {
      return Err(format!("OCI upload initiation failed with HTTP {}", start_resp.status));
    }
    let loc = start_resp.headers.get("location").ok_or_else(|| "OCI upload response missing `Location` header".to_owned())?;
    let upload_url = self.base_url.join(loc).map_err(|e| format!("invalid OCI upload Location `{loc}`: {e}"))?;
    let mut put_url = upload_url.clone();
    put_url.query_pairs_mut().append_pair("digest", digest);
    let put_resp = self.send_authed("PUT", put_url.as_str(), &[("content-type", "application/octet-stream")], Some(bytes), 64 * 1024).await?;
    if matches!(put_resp.status, 200 | 201) {
      return Ok(true);
    }
    if !matches!(put_resp.status, 400 | 405 | 501) {
      return Err(format!("OCI blob upload PUT failed with HTTP {}", put_resp.status));
    }
    // Chunked PATCH + PUT fallback.
    let end = bytes.len().saturating_sub(1);
    let range = format!("0-{end}");
    let patch_resp = self.send_authed("PATCH", upload_url.as_str(), &[("content-type", "application/octet-stream"), ("content-range", &range)], Some(bytes), 64 * 1024).await?;
    if !matches!(patch_resp.status, 200..=204) {
      return Err(format!("OCI chunked upload PATCH failed with HTTP {}", patch_resp.status));
    }
    let next_loc = patch_resp.headers.get("location").unwrap_or(loc);
    let mut final_url = self.base_url.join(next_loc).map_err(|e| format!("invalid OCI PATCH Location `{next_loc}`: {e}"))?;
    final_url.query_pairs_mut().append_pair("digest", digest);
    let final_resp = self.send_authed("PUT", final_url.as_str(), &[("content-type", "application/octet-stream")], Some(&[]), 64 * 1024).await?;
    if !matches!(final_resp.status, 200 | 201) {
      return Err(format!("OCI chunked upload final PUT failed with HTTP {}", final_resp.status));
    }
    Ok(true)
  }

  async fn put_manifest(&mut self, repo: &str, reference: &str, manifest_bytes: &[u8]) -> Result<Option<String>, String> {
    let url = self.endpoint(&format!("v2/{repo}/manifests/{reference}"))?;
    let resp = self.send_authed("PUT", &url, &[("content-type", OCI_MANIFEST_MEDIA_TYPE)], Some(manifest_bytes), 64 * 1024).await?;
    if !matches!(resp.status, 200 | 201) {
      return Err(format!("OCI manifest PUT failed with HTTP {}", resp.status));
    }
    Ok(resp.headers.get("docker-content-digest").map(str::to_owned))
  }

  async fn get_manifest(&mut self, repo: &str, reference: &str) -> Result<(Vec<u8>, Option<String>), String> {
    let url = self.endpoint(&format!("v2/{repo}/manifests/{reference}"))?;
    let accept = format!("{OCI_MANIFEST_MEDIA_TYPE}, application/vnd.docker.distribution.manifest.v2+json");
    let resp = self.send_authed("GET", &url, &[("accept", &accept)], None, MAX_OCI_MANIFEST_BYTES).await?;
    if !resp.is_success() {
      return Err(format!("OCI manifest GET `{repo}:{reference}` failed with HTTP {}", resp.status));
    }
    let hdr_digest = resp.headers.get("docker-content-digest").map(str::to_owned);
    let bytes = resp.bytes().await.map_err(|e| format!("failed to read OCI manifest body: {e}"))?;
    Ok((bytes.to_vec(), hdr_digest))
  }

  async fn fetch_blob_cached(&mut self, repo: &str, digest: &str, max_bytes: usize, cache_root: Option<&Path>) -> Result<(Vec<u8>, bool), String> {
    let hex = validate_sha256_digest(digest)?;
    let cache_path = cache_root.map(|root| root.join("oci").join("blobs").join("sha256").join(hex));
    if let Some(ref cp) = cache_path
      && let Ok(cached) = read_bounded_bytes(cp, max_bytes)
      && sha256_digest(&cached) == digest
    {
      return Ok((cached, true));
    }
    let url = self.endpoint(&format!("v2/{repo}/blobs/{digest}"))?;
    let resp = self.send_authed("GET", &url, &[], None, max_bytes).await?;
    if !resp.is_success() {
      return Err(format!("OCI blob GET `{digest}` failed with HTTP {}", resp.status));
    }
    let bytes = resp.bytes().await.map_err(|e| format!("failed to read OCI blob `{digest}`: {e}"))?.to_vec();
    let actual = sha256_digest(&bytes);
    if actual != digest {
      return Err(format!("OCI blob digest mismatch: expected `{digest}`, got `{actual}`"));
    }
    if let Some(ref cp) = cache_path {
      if let Some(parent) = non_empty_parent(cp) {
        let _ = create_dir_all_nofollow(parent, None);
      }
      let _ = write_file_atomic(cp, &bytes, "oci cache blob");
    }
    Ok((bytes, false))
  }
}

fn resolve_cache_dir(explicit: Option<&str>, base_dir: &Path) -> Option<PathBuf> {
  if let Some(p) = explicit {
    return Some(resolve_relative_path(base_dir, p));
  }
  if let Ok(v) = std::env::var("CORDIS_CACHE_DIR")
    && !v.trim().is_empty()
  {
    return Some(PathBuf::from(v));
  }
  if let Ok(v) = std::env::var("XDG_CACHE_HOME")
    && !v.trim().is_empty()
  {
    return Some(PathBuf::from(v).join("cordis"));
  }
  std::env::var("HOME").ok().filter(|v| !v.trim().is_empty()).map(|h| PathBuf::from(h).join(".cache/cordis"))
}

fn read_password_from_stdin() -> Result<String, String> {
  let mut buf = String::new();
  std::io::stdin().lock().take(4096).read_to_string(&mut buf).map_err(|e| format!("failed to read password from stdin: {e}"))?;
  Ok(buf.trim_end_matches(['\r', '\n']).to_owned())
}

fn resolve_auth(registry: &str, username: Option<&str>, password_stdin: bool, token_env: Option<&str>) -> Result<(Option<RegistryCredentials>, Option<String>), String> {
  if let Some(var) = token_env {
    let val = std::env::var(var).map_err(|_| format!("environment variable `{var}` referenced by `--token-env` is not set"))?;
    let trimmed = val.trim();
    if trimmed.is_empty() {
      return Err(format!("environment variable `{var}` referenced by `--token-env` is empty"));
    }
    if let Some(user) = username {
      return Ok((Some(RegistryCredentials { username: user.to_owned(), password: trimmed.to_owned() }), None));
    }
    return Ok((None, Some(trimmed.to_owned())));
  }
  if password_stdin {
    let pw = read_password_from_stdin()?;
    let user = username.ok_or_else(|| "`--password-stdin` requires `--username <user>`".to_owned())?;
    return Ok((Some(RegistryCredentials { username: user.to_owned(), password: pw }), None));
  }
  let docker_auths = load_docker_auth_map(None);
  let key = normalize_registry_key(registry);
  if let Some(mut creds) = docker_auths.get(&key).cloned() {
    if let Some(user) = username {
      creds.username = user.to_owned();
    }
    return Ok((Some(creds), None));
  }
  Ok((None, None))
}

fn discover_optional_file(explicit: Option<&str>, base_dir: &Path, candidates: &[PathBuf]) -> Option<PathBuf> {
  if let Some(raw) = explicit {
    return Some(resolve_relative_path(base_dir, raw));
  }
  candidates.iter().find(|p| p.is_file()).cloned()
}

pub async fn run_oci_push(opts: &OciPushOptions) -> Result<OciPushOutput, String> {
  let reference = OciReference::parse(&opts.reference)?;
  let base_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
  let wasm_path = resolve_relative_path(&base_dir, &opts.wasm_path);
  let wasm_bytes = read_bounded_bytes(&wasm_path, MAX_WASM_FILE_BYTES).map_err(|e| format!("failed to read `{}`: {e}", wasm_path.display()))?;
  validate_wasm_component_header(Some(&wasm_path), &wasm_bytes).map_err(|e| e.to_string())?;
  let wasm_digest = sha256_digest(&wasm_bytes);

  let sig_path = discover_optional_file(opts.sig_path.as_deref(), &base_dir, &[wasm_signature_sidecar_path(&wasm_path)]);
  let manifest_alt = PathBuf::from(format!("{}.manifest.bin", wasm_path.display()));
  let manifest_path = discover_optional_file(opts.manifest_path.as_deref(), &base_dir, &[oci_manifest_sidecar_path(&wasm_path), manifest_alt]);
  let prov_alt = PathBuf::from(format!("{}.provenance.json", wasm_path.display()));
  let prov_path = discover_optional_file(opts.provenance_path.as_deref(), &base_dir, &[wasm_provenance_sidecar_path(&wasm_path), prov_alt]);

  let mut layer_blobs: Vec<(&'static str, String, Vec<u8>)> = vec![(OCI_WASM_LAYER_MEDIA_TYPE, wasm_digest.clone(), wasm_bytes.clone())];
  let mut sidecars = Vec::new();
  if let Some(p) = sig_path {
    let b = read_bounded_bytes(&p, MAX_SIGNATURE_FILE_BYTES).map_err(|e| format!("failed to read signature `{}`: {e}", p.display()))?;
    layer_blobs.push((OCI_SIG_LAYER_MEDIA_TYPE, sha256_digest(&b), b));
    sidecars.push("signature".to_owned());
  }
  if let Some(p) = manifest_path {
    let b = read_bounded_bytes(&p, MAX_MANIFEST_FILE_BYTES).map_err(|e| format!("failed to read manifest `{}`: {e}", p.display()))?;
    layer_blobs.push((OCI_MANIFEST_LAYER_MEDIA_TYPE, sha256_digest(&b), b));
    sidecars.push("manifest".to_owned());
  }
  if let Some(p) = prov_path {
    let b = read_bounded_bytes(&p, MAX_DSSE_ENVELOPE_BYTES).map_err(|e| format!("failed to read provenance `{}`: {e}", p.display()))?;
    layer_blobs.push((OCI_PROVENANCE_LAYER_MEDIA_TYPE, sha256_digest(&b), b));
    sidecars.push("provenance".to_owned());
  }

  let (creds, static_token) = resolve_auth(&reference.registry, opts.username.as_deref(), opts.password_stdin, opts.token_env.as_deref())?;
  let ca_path = opts.ca_cert.as_deref().map(|p| resolve_relative_path(&base_dir, p));
  let mut client = OciClient::new(&reference.registry, opts.insecure_http, ca_path.as_deref(), creds, static_token)?;

  let res = async {
    let config_digest = sha256_digest(OCI_EMPTY_CONFIG_BYTES);
    let mut layers_uploaded = 0usize;
    if client.upload_blob(&reference.repository, &config_digest, OCI_EMPTY_CONFIG_BYTES).await? {
      layers_uploaded += 1;
    }
    let mut descriptors = Vec::with_capacity(layer_blobs.len());
    for (media_type, digest, bytes) in &layer_blobs {
      if client.upload_blob(&reference.repository, digest, bytes).await? {
        layers_uploaded += 1;
      }
      descriptors.push(OciDescriptor { media_type: (*media_type).to_owned(), digest: digest.clone(), size: bytes.len() as u64, annotations: BTreeMap::new() });
    }
    let mut annotations = BTreeMap::new();
    for (k, v) in &opts.annotations {
      annotations.insert(k.clone(), v.clone());
    }
    let manifest = OciManifest {
      schema_version: 2,
      media_type: Some(OCI_MANIFEST_MEDIA_TYPE.to_owned()),
      config: OciDescriptor { media_type: OCI_EMPTY_CONFIG_MEDIA_TYPE.to_owned(), digest: config_digest, size: OCI_EMPTY_CONFIG_BYTES.len() as u64, annotations: BTreeMap::new() },
      layers: descriptors,
      annotations,
    };
    let manifest_bytes = serde_json::to_vec(&manifest).map_err(|e| format!("failed to serialize OCI manifest: {e}"))?;
    let local_manifest_digest = sha256_digest(&manifest_bytes);
    let server_digest = client.put_manifest(&reference.repository, reference.manifest_ref(), &manifest_bytes).await?;
    if let Some(ref sd) = server_digest
      && sd != &local_manifest_digest
    {
      return Err(format!("registry returned mismatched manifest digest `{sd}` (expected `{local_manifest_digest}`)"));
    }
    Ok(OciPushOutput { reference: opts.reference.clone(), digest: local_manifest_digest, manifest_bytes: manifest_bytes.len(), wasm_digest, wasm_bytes: wasm_bytes.len(), layers_uploaded, sidecars })
  }
  .await;
  client.dispose().await;
  res
}

pub async fn run_oci_pull(opts: &OciPullOptions) -> Result<OciPullOutput, String> {
  let reference = OciReference::parse(&opts.reference)?;
  let base_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
  let out_path = opts.out_path.as_deref().map(|p| resolve_relative_path(&base_dir, p)).unwrap_or_else(|| base_dir.join(reference.default_wasm_filename()));
  let cache_root = resolve_cache_dir(opts.cache_dir.as_deref(), &base_dir);
  let trust_store = build_runtime_trust_store(&opts.trust_keys, &[], Some(&base_dir), None)?;
  let (creds, static_token) = resolve_auth(&reference.registry, opts.username.as_deref(), opts.password_stdin, opts.token_env.as_deref())?;
  let ca_path = opts.ca_cert.as_deref().map(|p| resolve_relative_path(&base_dir, p));
  let mut client = OciClient::new(&reference.registry, opts.insecure_http, ca_path.as_deref(), creds, static_token)?;

  let res = async {
    let (manifest_bytes, _hdr_digest) = client.get_manifest(&reference.repository, reference.manifest_ref()).await?;
    let manifest_digest = sha256_digest(&manifest_bytes);
    if let Some(ref pinned) = reference.digest
      && pinned != &manifest_digest
    {
      return Err(format!("OCI manifest digest mismatch: expected `{pinned}`, got `{manifest_digest}`"));
    }
    let manifest: OciManifest = serde_json::from_slice(&manifest_bytes).map_err(|e| format!("invalid OCI manifest JSON: {e}"))?;
    let wasm_layer =
      manifest.layers.iter().find(|l| l.media_type == OCI_WASM_LAYER_MEDIA_TYPE).ok_or_else(|| format!("OCI manifest `{manifest_digest}` contains no `{OCI_WASM_LAYER_MEDIA_TYPE}` layer"))?;
    let mut cache_hits = 0usize;
    let (wasm_bytes, hit) = client.fetch_blob_cached(&reference.repository, &wasm_layer.digest, MAX_WASM_FILE_BYTES, cache_root.as_deref()).await?;
    cache_hits += usize::from(hit);
    validate_wasm_component_header(Some(&out_path), &wasm_bytes).map_err(|e| e.to_string())?;

    let mut sig_bytes: Option<Vec<u8>> = None;
    let mut sidecar_manifest_bytes: Option<Vec<u8>> = None;
    let mut prov_bytes: Option<Vec<u8>> = None;
    for layer in &manifest.layers {
      if layer.media_type == OCI_SIG_LAYER_MEDIA_TYPE && sig_bytes.is_none() {
        let (b, h) = client.fetch_blob_cached(&reference.repository, &layer.digest, MAX_SIGNATURE_FILE_BYTES, cache_root.as_deref()).await?;
        cache_hits += usize::from(h);
        sig_bytes = Some(b);
      } else if layer.media_type == OCI_MANIFEST_LAYER_MEDIA_TYPE && sidecar_manifest_bytes.is_none() {
        let (b, h) = client.fetch_blob_cached(&reference.repository, &layer.digest, MAX_MANIFEST_FILE_BYTES, cache_root.as_deref()).await?;
        cache_hits += usize::from(h);
        sidecar_manifest_bytes = Some(b);
      } else if layer.media_type == OCI_PROVENANCE_LAYER_MEDIA_TYPE && prov_bytes.is_none() {
        let (b, h) = client.fetch_blob_cached(&reference.repository, &layer.digest, MAX_DSSE_ENVELOPE_BYTES, cache_root.as_deref()).await?;
        cache_hits += usize::from(h);
        prov_bytes = Some(b);
      }
    }

    let verified = if let Some(ref store) = trust_store {
      let decoded_manifest = decode_optional_sidecar(Some(&oci_manifest_sidecar_path(&out_path)), sidecar_manifest_bytes.as_deref())?.map(|(_, m)| m);
      let envelope = decode_bundle_envelope(sig_bytes.as_deref(), decoded_manifest.as_ref())
        .map_err(|e| format!("failed to decode ML-DSA-65 signature from OCI artifact: {e}"))?
        .ok_or_else(|| format!("OCI artifact `{}` is unsigned (missing ML-DSA-65 signature layer)", opts.reference))?;
      let expected_name = crate::signing::resolve_wasm_plugin_name_with_manifest(&out_path, None, decoded_manifest.as_ref(), None);
      verify_wasm_bundle_envelope(store, &out_path, &wasm_bytes, &envelope, decoded_manifest.as_ref(), expected_name.as_deref(), ManifestCheckMode::WithFallback)
        .map_err(|e| format!("ML-DSA-65 signature verification failed for OCI artifact `{}`: {e}", opts.reference))?;
      true
    } else {
      false
    };

    if let Some(parent) = non_empty_parent(&out_path) {
      create_dir_all_nofollow(parent, None).map_err(|e| format!("failed to create output directory `{}`: {e}", parent.display()))?;
    }
    write_file_atomic(&out_path, &wasm_bytes, "pulled wasm component")?;
    let mut sidecars = Vec::new();
    if let Some(bytes) = sig_bytes {
      let sp = wasm_signature_sidecar_path(&out_path);
      write_file_atomic(&sp, &bytes, "pulled wasm signature")?;
      sidecars.push(sp);
    }
    if let Some(bytes) = sidecar_manifest_bytes {
      let mp = oci_manifest_sidecar_path(&out_path);
      write_file_atomic(&mp, &bytes, "pulled wasm manifest")?;
      sidecars.push(mp);
    }
    if let Some(bytes) = prov_bytes {
      let pp = wasm_provenance_sidecar_path(&out_path);
      write_file_atomic(&pp, &bytes, "pulled wasm provenance")?;
      sidecars.push(pp);
    }
    Ok(OciPullOutput {
      reference: opts.reference.clone(),
      digest: manifest_digest,
      wasm_path: out_path,
      wasm_digest: wasm_layer.digest.clone(),
      wasm_bytes: wasm_bytes.len(),
      cache_hits,
      verified,
      sidecars,
    })
  }
  .await;
  client.dispose().await;
  res
}

pub async fn run_oci(action: &OciAction) -> Result<CommandOutput, String> {
  match action {
    OciAction::Push(o) => {
      let out = run_oci_push(o).await?;
      if o.json {
        serde_json::to_string_pretty(&out).map(CommandOutput::Payload).map_err(|e| format!("JSON encode failed: {e}"))
      } else {
        Ok(CommandOutput::Status(format!("Pushed {} ({})\n  wasm: {} ({} bytes, {} blob(s) uploaded)", out.reference, out.digest, out.wasm_digest, out.wasm_bytes, out.layers_uploaded)))
      }
    }
    OciAction::Pull(o) => {
      let out = run_oci_pull(o).await?;
      if o.json {
        serde_json::to_string_pretty(&out).map(CommandOutput::Payload).map_err(|e| format!("JSON encode failed: {e}"))
      } else {
        let ver = if out.verified { ", ML-DSA-65 verified" } else { "" };
        Ok(CommandOutput::Status(format!("Pulled {} ({}) -> {} ({} bytes, {} cache hit(s){ver})", out.reference, out.digest, out.wasm_path.display(), out.wasm_bytes, out.cache_hits)))
      }
    }
  }
}
