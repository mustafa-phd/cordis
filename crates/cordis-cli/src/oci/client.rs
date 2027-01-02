use super::auth::{StoredCredentialTarget, erase_credentials, normalize_registry_server, resolve_stored_credentials, store_credentials};
use super::{
  AuthChallenge, OCI_EMPTY_CONFIG_BYTES, OCI_EMPTY_CONFIG_MEDIA_TYPE, OCI_MANIFEST_LAYER_MEDIA_TYPE, OCI_MANIFEST_MEDIA_TYPE, OCI_PROVENANCE_LAYER_MEDIA_TYPE, OCI_SIG_LAYER_MEDIA_TYPE,
  OCI_TUF_SNAPSHOT_LAYER_MEDIA_TYPE, OCI_TUF_TARGETS_LAYER_MEDIA_TYPE, OCI_TUF_TIMESTAMP_LAYER_MEDIA_TYPE, OCI_WASM_LAYER_MEDIA_TYPE, OciReference, RegistryCredentials, parse_www_authenticate,
  sha256_digest, validate_sha256_digest,
};
use crate::cli::{OciAction, OciLoginOptions, OciLogoutOptions, OciPullOptions, OciPushOptions};
use crate::commands::CommandOutput;
use crate::runtime::{build_runtime_trust_store, build_slsa_provenance_policy};
use crate::signing::write_file_atomic;
use crate::wasm_host::{ManifestCheckMode, load_wasm_manifest_file, verify_wasm_bundle_envelope};
use crate::{MAX_MANIFEST_FILE_BYTES, MAX_SIGNATURE_FILE_BYTES, MAX_WASM_FILE_BYTES, encode_postcard};
use base64::Engine as _;
use cordis_core::Context;
use cordis_fs::{create_dir_all_nofollow, non_empty_parent, read_bounded_bytes, resolve_relative_path};
use cordis_http::{Bytes, Http, HttpConfig, HttpResponse, HttpTlsConfig, RedirectMode, RequestBody};
use cordis_package_wasm::manifest::sidecar_io::{decode_bundle_envelope, decode_optional_sidecar, find_wasm_sidecar_manifest};
use cordis_package_wasm::{
  DsseEnvelope, MAX_DSSE_ENVELOPE_BYTES, MAX_TUF_METADATA_BYTES, SlsaProvenancePolicy, TUF_SNAPSHOT_FILENAME, TUF_TARGETS_FILENAME, TUF_TIMESTAMP_FILENAME, TufMetadataBundle, TufMetadataState,
  load_tuf_state, save_tuf_state_atomic, validate_wasm_component_header, verify_tuf_bundle_for_wasm_at, verify_wasm_slsa_provenance, wasm_provenance_sidecar_path, wasm_signature_sidecar_path,
};
use futures_util::future::try_join_all;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::{Mutex, RwLock};
use url::Url;

fn oci_manifest_sidecar_path(wasm_path: &Path) -> PathBuf {
  cordis_integrity::sidecar_path_for(wasm_path, "postcard")
}

fn oci_manifest_sidecar_candidates(wasm_path: &Path) -> [PathBuf; 3] {
  let primary = oci_manifest_sidecar_path(wasm_path);
  let stem_sidecar = wasm_path.with_extension("manifest.postcard");
  let legacy_bin = cordis_integrity::sidecar_path_for(wasm_path, "manifest.bin");
  [primary, stem_sidecar, legacy_bin]
}

fn remove_stale_sidecar(path: &Path, label: &str) -> Result<(), String> {
  match std::fs::remove_file(path) {
    Ok(()) => Ok(()),
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
    Err(e) => Err(format!("failed to remove stale {label} `{}`: {e}", path.display())),
  }
}

const MAX_OCI_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
const MAX_CA_CERT_BYTES: usize = 1024 * 1024;
const MAX_OCI_REDIRECT_HOPS: usize = 10;

fn is_loopback_url(url: &Url) -> bool {
  match url.host() {
    Some(url::Host::Domain(h)) => h.eq_ignore_ascii_case("localhost") || h.to_ascii_lowercase().ends_with(".localhost"),
    Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
    Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
    None => false,
  }
}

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

#[derive(Debug, Deserialize)]
struct PulledOciManifest {
  #[serde(rename = "schemaVersion")]
  schema_version: u32,
  #[serde(rename = "mediaType", default)]
  media_type: Option<String>,
  #[serde(default)]
  config: Option<OciDescriptor>,
  #[serde(default)]
  layers: Option<Vec<OciDescriptor>>,
  #[serde(default)]
  manifests: Option<Vec<OciDescriptor>>,
}

#[derive(Deserialize)]
struct BearerTokenResponse {
  token: Option<String>,
  access_token: Option<String>,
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
  pub tuf_verified: bool,
  pub sidecars: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OciLoginOutput {
  pub server: String,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub username: Option<String>,
  pub storage: String,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub helper: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub config_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OciLogoutOutput {
  pub server: String,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub helper: Option<String>,
  pub removed_from_config: bool,
}

#[derive(Clone)]
struct CachedBearer {
  token: String,
  realm: String,
  service: Option<String>,
  scope: Option<String>,
}

impl CachedBearer {
  fn satisfies(&self, realm: &str, service: Option<&str>, required_scope: Option<&str>) -> bool {
    self.realm == realm && self.service.as_deref() == service && scope_satisfies(self.scope.as_deref(), required_scope)
  }
}

fn scope_satisfies(granted: Option<&str>, required: Option<&str>) -> bool {
  let Some(req) = required.map(str::trim).filter(|s| !s.is_empty()) else {
    return true;
  };
  let Some(grant) = granted.map(str::trim).filter(|s| !s.is_empty()) else {
    return false;
  };
  if grant == req {
    return true;
  }
  req.split_ascii_whitespace().all(|r| grant.split_ascii_whitespace().any(|g| scope_entry_satisfies(g, r)))
}

fn scope_entry_satisfies(granted: &str, required: &str) -> bool {
  if granted == required {
    return true;
  }
  let (Some((g_kind, g_name, g_actions)), Some((r_kind, r_name, r_actions))) = (parse_scope_entry(granted), parse_scope_entry(required)) else {
    return false;
  };
  if g_kind != r_kind || g_name != r_name {
    return false;
  }
  let mut req_actions = r_actions.split(',').map(str::trim).filter(|a| !a.is_empty()).peekable();
  req_actions.peek().is_some() && req_actions.all(|ra| g_actions.split(',').map(str::trim).any(|ga| ga == "*" || ga == ra))
}

fn parse_scope_entry(entry: &str) -> Option<(&str, &str, &str)> {
  let (kind, rest) = entry.split_once(':')?;
  let (name, actions) = rest.rsplit_once(':')?;
  if kind.is_empty() || name.is_empty() || actions.is_empty() {
    return None;
  }
  Some((kind, name, actions))
}

struct OciClient {
  ctx: Context,
  http: Http,
  base_url: Url,
  host_is_loopback: bool,
  creds: Option<RegistryCredentials>,
  static_token: Option<String>,
  cached_bearer: RwLock<Option<CachedBearer>>,
  refresh_lock: Mutex<()>,
  basic_authorized: AtomicBool,
}

impl OciClient {
  fn new(registry: &str, insecure_http: bool, ca_cert: Option<&Path>, creds: Option<RegistryCredentials>, static_token: Option<String>) -> Result<Self, String> {
    let scheme = if insecure_http { "http" } else { "https" };
    let base_url = Url::parse(&format!("{scheme}://{registry}/")).map_err(|e| format!("invalid registry URL `{registry}`: {e}"))?;
    let host_is_loopback = is_loopback_url(&base_url);
    let mut cfg = HttpConfig::new().https_only(!insecure_http).block_private_ips(true).allow_loopback(false).redirect(RedirectMode::Manual).max_body_bytes(MAX_WASM_FILE_BYTES);
    if let Some(ca_path) = ca_cert {
      let pem = read_bounded_bytes(ca_path, MAX_CA_CERT_BYTES).map_err(|e| format!("failed to read CA cert `{}`: {e}", ca_path.display()))?;
      cfg = cfg.tls(HttpTlsConfig::new().with_custom_ca_pem(pem));
    }
    let ctx = Context::new();
    let http = Http::register(&ctx, cfg).map_err(|e| format!("failed to initialize HTTP client: {e}"))?;
    Ok(Self { ctx, http, base_url, host_is_loopback, creds, static_token, cached_bearer: RwLock::new(None), refresh_lock: Mutex::new(()), basic_authorized: AtomicBool::new(false) })
  }

  async fn dispose(self) {
    let _ = self.ctx.fiber().dispose().await;
  }

  fn endpoint(&self, path: &str) -> Result<String, String> {
    self.base_url.join(path.trim_start_matches('/')).map(String::from).map_err(|e| format!("failed to build OCI URL `{path}`: {e}"))
  }

  fn is_same_origin(&self, target: &Url) -> bool {
    self.base_url.origin() == target.origin()
  }

  fn validate_remote_url(&self, url: &Url, kind: &str) -> Result<(), String> {
    if self.base_url.scheme() == "https" && url.scheme() != "https" {
      return Err(format!("refusing non-HTTPS {kind} `{url}` for HTTPS registry `{}`", self.base_url));
    }
    if !matches!(url.scheme(), "http" | "https") {
      return Err(format!("unsupported {kind} scheme `{}` in `{url}`", url.scheme()));
    }
    if is_loopback_url(url) && !self.is_same_origin(url) {
      return Err(format!("refusing non-same-origin loopback {kind} `{url}` for registry `{}`", self.base_url));
    }
    Ok(())
  }

  fn validate_realm_url(&self, token_url: &Url) -> Result<(), String> {
    if token_url.host_str().is_none() {
      return Err(format!("invalid Bearer realm `{token_url}`: missing host"));
    }
    self.validate_remote_url(token_url, "Bearer realm")
  }

  fn is_trusted_auth_realm(&self, token_url: &Url) -> bool {
    if self.is_same_origin(token_url) {
      return true;
    }
    // Documented sibling auth host for Docker Hub over HTTPS.
    token_url.scheme() == "https"
      && token_url.port().is_none()
      && self.base_url.host_str().is_some_and(|h| h.eq_ignore_ascii_case("registry-1.docker.io"))
      && token_url.host_str().is_some_and(|h| h.eq_ignore_ascii_case("auth.docker.io"))
  }

  fn validate_upload_url(&self, url: &Url) -> Result<(), String> {
    self.validate_remote_url(url, "OCI upload Location")
  }

  fn basic_auth_header(&self) -> Option<String> {
    self.creds.as_ref().map(|c| {
      let raw = format!("{}:{}", c.username, c.password);
      format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(raw))
    })
  }

  async fn current_auth_header(&self) -> (Option<String>, Option<String>) {
    if let Some(cached) = self.cached_bearer.read().await.as_ref() {
      return (Some(format!("Bearer {}", cached.token)), Some(cached.token.clone()));
    }
    if let Some(ref tok) = self.static_token {
      return (Some(format!("Bearer {tok}")), None);
    }
    if self.basic_authorized.load(Ordering::Acquire) {
      return (self.basic_auth_header(), None);
    }
    (None, None)
  }

  async fn send_once(&self, method: &str, url: &str, headers: &[(&str, &str)], body: Option<RequestBody>, max_bytes: usize, auth: Option<&str>) -> Result<HttpResponse, String> {
    let mut hop_url = Url::parse(url).map_err(|e| format!("invalid OCI URL `{url}`: {e}"))?;
    let mut cur_method = method;
    let mut cur_body = body;
    let mut cur_auth = auth;
    for hop in 0..=MAX_OCI_REDIRECT_HOPS {
      let mut req = self.http.request_builder(cur_method, hop_url.as_str()).max_body_bytes(max_bytes);
      if self.host_is_loopback && self.is_same_origin(&hop_url) {
        req = req.allow_loopback(true);
      }
      for &(k, v) in headers {
        req = req.header(k, v);
      }
      if let Some(a) = cur_auth {
        req = req.header("authorization", a);
      }
      if let Some(ref b) = cur_body {
        req = req.body(b.clone());
      }
      let resp = req.send().await.map_err(|e| format!("OCI {cur_method} `{hop_url}` failed: {e}"))?;
      if !matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
        return Ok(resp);
      }
      if hop == MAX_OCI_REDIRECT_HOPS {
        return Err(format!("OCI {cur_method} `{url}` exceeded maximum redirect limit ({MAX_OCI_REDIRECT_HOPS})"));
      }
      let loc = resp.headers.get("location").ok_or_else(|| format!("OCI redirect (HTTP {}) from `{hop_url}` missing `Location` header", resp.status))?;
      let next_url = hop_url.join(loc).map_err(|e| format!("invalid OCI redirect Location `{loc}` from `{hop_url}`: {e}"))?;
      if !matches!(next_url.scheme(), "http" | "https") {
        return Err(format!("unsupported OCI redirect scheme `{}` in `{next_url}`", next_url.scheme()));
      }
      if (hop_url.scheme() == "https" || self.base_url.scheme() == "https") && next_url.scheme() != "https" {
        return Err(format!("refusing HTTPS to HTTP redirect downgrade from `{hop_url}` to `{next_url}`"));
      }
      if is_loopback_url(&next_url) && !self.is_same_origin(&next_url) {
        return Err(format!("refusing non-same-origin loopback redirect from `{hop_url}` to `{next_url}`"));
      }
      if next_url.origin() != hop_url.origin() {
        cur_auth = None;
      }
      if resp.status == 303 || (matches!(resp.status, 301 | 302) && !matches!(cur_method, "GET" | "HEAD")) {
        cur_method = "GET";
        cur_body = None;
      }
      hop_url = next_url;
    }
    Err(format!("OCI {method} `{url}` exceeded maximum redirect limit ({MAX_OCI_REDIRECT_HOPS})"))
  }

  async fn send_authed(&self, method: &str, url: &str, headers: &[(&str, &str)], body: Option<RequestBody>, max_bytes: usize) -> Result<HttpResponse, String> {
    let (auth, used_bearer) = self.current_auth_header().await;
    let resp = self.send_once(method, url, headers, body.clone(), max_bytes, auth.as_deref()).await?;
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
        let _guard = self.refresh_lock.lock().await;
        if let Some(current) = self.cached_bearer.read().await.as_ref()
          && used_bearer.as_deref() != Some(current.token.as_str())
          && current.satisfies(&realm, service.as_deref(), scope.as_deref())
        {
          Some(format!("Bearer {}", current.token))
        } else {
          let mut token_url = Url::parse(&realm).map_err(|e| format!("invalid Bearer realm `{realm}`: {e}"))?;
          self.validate_realm_url(&token_url)?;
          {
            let mut qp = token_url.query_pairs_mut();
            if let Some(svc) = service.as_deref() {
              qp.append_pair("service", svc);
            }
            if let Some(sc) = scope.as_deref() {
              qp.append_pair("scope", sc);
            }
          }
          let token_auth = if self.is_trusted_auth_realm(&token_url) { self.basic_auth_header().or_else(|| self.static_token.as_ref().map(|tok| format!("Bearer {tok}"))) } else { None };
          let tok_resp = self.send_once("GET", token_url.as_str(), &[("accept", "application/json")], None, MAX_OCI_MANIFEST_BYTES, token_auth.as_deref()).await?;
          if !tok_resp.is_success() {
            return Err(format!("OCI token exchange at `{realm}` failed with HTTP {}", tok_resp.status));
          }
          let tok_bytes = tok_resp.bytes().await.map_err(|e| format!("failed to read token response: {e}"))?;
          let tok_json: BearerTokenResponse = serde_json::from_slice(&tok_bytes).map_err(|e| format!("invalid token JSON: {e}"))?;
          let token = tok_json
            .token
            .filter(|t| !t.trim().is_empty())
            .or_else(|| tok_json.access_token.filter(|t| !t.trim().is_empty()))
            .ok_or_else(|| "OCI token response missing non-empty `token` / `access_token`".to_owned())?;
          let new_cached = CachedBearer { token: token.clone(), realm, service, scope };
          let mut cache = self.cached_bearer.write().await;
          let keep_existing = cache.as_ref().is_some_and(|existing| {
            used_bearer.as_deref() != Some(existing.token.as_str())
              && existing.satisfies(&new_cached.realm, new_cached.service.as_deref(), new_cached.scope.as_deref())
              && !new_cached.satisfies(&existing.realm, existing.service.as_deref(), existing.scope.as_deref())
          });
          if !keep_existing {
            *cache = Some(new_cached);
          }
          Some(format!("Bearer {token}"))
        }
      }
      AuthChallenge::Basic { .. } => {
        self.basic_authorized.store(true, Ordering::Release);
        self.basic_auth_header()
      }
    };
    let Some(retry_auth) = retry_auth else {
      return Ok(resp);
    };
    if auth.as_deref() == Some(retry_auth.as_str()) {
      return Ok(resp);
    }
    self.send_once(method, url, headers, body, max_bytes, Some(&retry_auth)).await
  }

  async fn verify_login(&self, server: &str) -> Result<(), String> {
    let url = self.endpoint("v2/")?;
    // Proactively send explicit credentials on `/v2/` so registries that allow anonymous `/v2/`
    // or require Basic auth still validate the supplied credentials instead of succeeding anonymously.
    let initial_auth = if let Some(ref tok) = self.static_token { Some(format!("Bearer {tok}")) } else { self.basic_auth_header() };
    let resp = self.send_once("GET", &url, &[], None, 64 * 1024, initial_auth.as_deref()).await?;
    if resp.is_success() {
      return Ok(());
    }
    if resp.status != 401 {
      return Err(format!("OCI login to `{server}` failed with HTTP {}", resp.status));
    }
    let Some(www) = resp.headers.get("www-authenticate") else {
      return Err(format!("OCI login to `{server}` failed with HTTP 401"));
    };
    let Some(AuthChallenge::Bearer { realm, service, scope }) = parse_www_authenticate(www) else {
      return Err(format!("OCI login to `{server}` failed with HTTP 401"));
    };
    let mut token_url = Url::parse(&realm).map_err(|e| format!("invalid Bearer realm `{realm}`: {e}"))?;
    self.validate_realm_url(&token_url)?;
    {
      let mut qp = token_url.query_pairs_mut();
      if let Some(svc) = service.as_deref() {
        qp.append_pair("service", svc);
      }
      if let Some(sc) = scope.as_deref() {
        qp.append_pair("scope", sc);
      }
    }
    // Never fall back to anonymous token exchange during login: credentials must be transmitted
    // to a trusted auth realm and accepted.
    if !self.is_trusted_auth_realm(&token_url) {
      return Err(format!("OCI login to `{server}` refused untrusted Bearer auth realm `{realm}`"));
    }
    let token_auth = if let Some(basic) = self.basic_auth_header() { Some(basic) } else { self.static_token.as_ref().map(|tok| format!("Bearer {tok}")) };
    let tok_resp = self.send_once("GET", token_url.as_str(), &[("accept", "application/json")], None, MAX_OCI_MANIFEST_BYTES, token_auth.as_deref()).await?;
    if !tok_resp.is_success() {
      return Err(format!("OCI login token exchange at `{realm}` failed with HTTP {}", tok_resp.status));
    }
    let tok_bytes = tok_resp.bytes().await.map_err(|e| format!("failed to read token response: {e}"))?;
    let tok_json: BearerTokenResponse = serde_json::from_slice(&tok_bytes).map_err(|e| format!("invalid token JSON: {e}"))?;
    let token = tok_json
      .token
      .filter(|t| !t.trim().is_empty())
      .or_else(|| tok_json.access_token.filter(|t| !t.trim().is_empty()))
      .ok_or_else(|| "OCI token response missing non-empty `token` / `access_token`".to_owned())?;
    let retry_auth = format!("Bearer {token}");
    let retry_resp = self.send_once("GET", &url, &[], None, 64 * 1024, Some(&retry_auth)).await?;
    if !retry_resp.is_success() {
      return Err(format!("OCI login to `{server}` failed with HTTP {}", retry_resp.status));
    }
    Ok(())
  }

  async fn send_upload(&self, method: &str, url: &Url, headers: &[(&str, &str)], body: Option<RequestBody>, max_bytes: usize) -> Result<HttpResponse, String> {
    if self.is_same_origin(url) { self.send_authed(method, url.as_str(), headers, body, max_bytes).await } else { self.send_once(method, url.as_str(), headers, body, max_bytes, None).await }
  }

  async fn blob_exists(&self, repo: &str, digest: &str) -> Result<bool, String> {
    let url = self.endpoint(&format!("v2/{repo}/blobs/{digest}"))?;
    let resp = self.send_authed("HEAD", &url, &[], None, 64 * 1024).await?;
    Ok(resp.status == 200)
  }

  async fn upload_blob(&self, repo: &str, digest: &str, body: RequestBody, body_len: usize) -> Result<bool, String> {
    if self.blob_exists(repo, digest).await? {
      return Ok(false);
    }
    let start_url = self.endpoint(&format!("v2/{repo}/blobs/uploads/"))?;
    let start_resp = self.send_authed("POST", &start_url, &[("content-length", "0")], Some(RequestBody::Empty), 64 * 1024).await?;
    if !matches!(start_resp.status, 201 | 202) {
      return Err(format!("OCI upload initiation failed with HTTP {}", start_resp.status));
    }
    let loc = start_resp.headers.get("location").ok_or_else(|| "OCI upload response missing `Location` header".to_owned())?;
    let start_parsed = Url::parse(&start_url).map_err(|e| format!("invalid OCI upload start URL `{start_url}`: {e}"))?;
    let upload_url = start_parsed.join(loc).map_err(|e| format!("invalid OCI upload Location `{loc}`: {e}"))?;
    self.validate_upload_url(&upload_url)?;
    let mut put_url = upload_url.clone();
    put_url.query_pairs_mut().append_pair("digest", digest);
    let put_resp = self.send_upload("PUT", &put_url, &[("content-type", "application/octet-stream")], Some(body.clone()), 64 * 1024).await?;
    if matches!(put_resp.status, 200 | 201) {
      return Ok(true);
    }
    if !matches!(put_resp.status, 400 | 405 | 501) {
      return Err(format!("OCI blob upload PUT failed with HTTP {}", put_resp.status));
    }
    // Chunked PATCH + PUT fallback.
    let patch_resp = if body_len == 0 {
      self.send_upload("PATCH", &upload_url, &[("content-type", "application/octet-stream"), ("content-length", "0")], Some(RequestBody::Empty), 64 * 1024).await?
    } else {
      let end = body_len - 1;
      let range = format!("0-{end}");
      self.send_upload("PATCH", &upload_url, &[("content-type", "application/octet-stream"), ("content-range", &range)], Some(body), 64 * 1024).await?
    };
    if !matches!(patch_resp.status, 200..=204) {
      return Err(format!("OCI chunked upload PATCH failed with HTTP {}", patch_resp.status));
    }
    let mut final_url = match patch_resp.headers.get("location") {
      Some(next_loc) => upload_url.join(next_loc).map_err(|e| format!("invalid OCI PATCH Location `{next_loc}`: {e}"))?,
      None => upload_url.clone(),
    };
    self.validate_upload_url(&final_url)?;
    final_url.query_pairs_mut().append_pair("digest", digest);
    let final_resp = self.send_upload("PUT", &final_url, &[("content-type", "application/octet-stream")], Some(RequestBody::Empty), 64 * 1024).await?;
    if !matches!(final_resp.status, 200 | 201) {
      return Err(format!("OCI chunked upload final PUT failed with HTTP {}", final_resp.status));
    }
    Ok(true)
  }

  async fn put_manifest(&self, repo: &str, reference: &str, manifest_bytes: RequestBody) -> Result<Option<String>, String> {
    let url = self.endpoint(&format!("v2/{repo}/manifests/{reference}"))?;
    let resp = self.send_authed("PUT", &url, &[("content-type", OCI_MANIFEST_MEDIA_TYPE)], Some(manifest_bytes), 64 * 1024).await?;
    if !matches!(resp.status, 200 | 201) {
      return Err(format!("OCI manifest PUT failed with HTTP {}", resp.status));
    }
    Ok(resp.headers.get("docker-content-digest").map(str::to_owned))
  }

  async fn get_manifest(&self, repo: &str, reference: &str) -> Result<(Bytes, Option<String>), String> {
    let url = self.endpoint(&format!("v2/{repo}/manifests/{reference}"))?;
    let accept = format!("{OCI_MANIFEST_MEDIA_TYPE}, application/vnd.docker.distribution.manifest.v2+json");
    let resp = self.send_authed("GET", &url, &[("accept", &accept)], None, MAX_OCI_MANIFEST_BYTES).await?;
    if !resp.is_success() {
      return Err(format!("OCI manifest GET `{repo}:{reference}` failed with HTTP {}", resp.status));
    }
    let hdr_digest = resp.headers.get("docker-content-digest").map(str::to_owned);
    let bytes = resp.bytes().await.map_err(|e| format!("failed to read OCI manifest body: {e}"))?;
    Ok((bytes, hdr_digest))
  }

  async fn fetch_blob_cached(&self, repo: &str, digest: &str, expected_size: u64, max_bytes: usize, cache_root: Option<&Path>) -> Result<(Bytes, bool), String> {
    let hex = validate_sha256_digest(digest)?;
    if expected_size > max_bytes as u64 {
      return Err(format!("OCI blob `{digest}` descriptor size {expected_size} exceeds limit {max_bytes}"));
    }
    let cache_path = cache_root.map(|root| root.join("oci").join("blobs").join("sha256").join(hex));
    if let Some(cp) = cache_path.clone() {
      let expected = digest.to_owned();
      let cached = crate::blocking(
        move || -> Result<Option<Bytes>, String> {
          if let Ok(buf) = read_bounded_bytes(&cp, max_bytes)
            && buf.len() as u64 == expected_size
            && sha256_digest(&buf) == expected
          {
            return Ok(Some(Bytes::from(buf)));
          }
          Ok(None)
        },
        |e| format!("OCI cache read task failed: {e}"),
      )
      .await?;
      if let Some(buf) = cached {
        return Ok((buf, true));
      }
    }
    let url = self.endpoint(&format!("v2/{repo}/blobs/{digest}"))?;
    let resp = self.send_authed("GET", &url, &[], None, max_bytes).await?;
    if !resp.is_success() {
      return Err(format!("OCI blob GET `{digest}` failed with HTTP {}", resp.status));
    }
    if let Some(hd) = resp.headers.get("docker-content-digest")
      && hd.trim() != digest
    {
      return Err(format!("OCI blob `Docker-Content-Digest` header mismatch: header `{hd}`, expected `{digest}`"));
    }
    let bytes = resp.bytes().await.map_err(|e| format!("failed to read OCI blob `{digest}`: {e}"))?;
    if bytes.len() as u64 != expected_size {
      return Err(format!("OCI blob `{digest}` size mismatch: descriptor declared {expected_size} bytes, got {} bytes", bytes.len()));
    }
    let verify_bytes = bytes.clone();
    let expected = digest.to_owned();
    crate::blocking(
      move || -> Result<(), String> {
        let actual = sha256_digest(&verify_bytes);
        if actual != expected {
          return Err(format!("OCI blob digest mismatch: expected `{expected}`, got `{actual}`"));
        }
        if let Some(ref cp) = cache_path {
          if let Some(parent) = non_empty_parent(cp) {
            let _ = create_dir_all_nofollow(parent, None);
          }
          let _ = write_file_atomic(cp, &verify_bytes, "oci cache blob");
        }
        Ok(())
      },
      |e| format!("OCI blob verify/cache task failed: {e}"),
    )
    .await?;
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

type ResolvedAuth = (Option<RegistryCredentials>, Option<String>);

fn resolve_explicit_auth(username: Option<&str>, password_stdin: bool, token_env: Option<&str>) -> Result<Option<ResolvedAuth>, String> {
  if password_stdin && token_env.is_some() {
    return Err("cannot use `--password-stdin` and `--token-env` together".to_owned());
  }
  if let Some(var) = token_env {
    let val = std::env::var(var).map_err(|_| format!("environment variable `{var}` referenced by `--token-env` is not set"))?;
    let trimmed = val.trim();
    if trimmed.is_empty() {
      return Err(format!("environment variable `{var}` referenced by `--token-env` is empty"));
    }
    if let Some(user) = username.map(str::trim).filter(|u| !u.is_empty()) {
      return Ok(Some((Some(RegistryCredentials { username: user.to_owned(), password: trimmed.to_owned() }), None)));
    }
    return Ok(Some((None, Some(trimmed.to_owned()))));
  }
  if password_stdin {
    let user = username.map(str::trim).filter(|u| !u.is_empty()).ok_or_else(|| "`--password-stdin` requires a non-empty `--username <user>`".to_owned())?;
    let pw = read_password_from_stdin()?;
    return Ok(Some((Some(RegistryCredentials { username: user.to_owned(), password: pw }), None)));
  }
  Ok(None)
}

async fn resolve_auth(registry: &str, username: Option<&str>, password_stdin: bool, token_env: Option<&str>) -> Result<(Option<RegistryCredentials>, Option<String>), String> {
  if let Some(explicit) = resolve_explicit_auth(username, password_stdin, token_env)? {
    return Ok(explicit);
  }
  if let Some(mut creds) = resolve_stored_credentials(registry, None).await? {
    if let Some(user) = username.map(str::trim).filter(|u| !u.is_empty()) {
      creds.username = user.to_owned();
      return Ok((Some(creds), None));
    }
    if creds.username.is_empty() && !creds.password.is_empty() {
      return Ok((None, Some(creds.password)));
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

fn discover_manifest_sidecar(explicit: Option<&str>, base_dir: &Path, wasm_path: &Path) -> Option<PathBuf> {
  if let Some(raw) = explicit {
    return Some(resolve_relative_path(base_dir, raw));
  }
  if let Some(found) = find_wasm_sidecar_manifest(wasm_path) {
    return Some(found);
  }
  let legacy_path = cordis_integrity::sidecar_path_for(wasm_path, "manifest.bin");
  legacy_path.is_file().then_some(legacy_path)
}

pub async fn run_oci_push(opts: &OciPushOptions) -> Result<OciPushOutput, String> {
  let reference = OciReference::parse(&opts.reference)?;
  let base_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
  let (creds, static_token) = resolve_auth(&reference.registry, opts.username.as_deref(), opts.password_stdin, opts.token_env.as_deref()).await?;
  let ca_path = opts.ca_cert.as_deref().map(|p| resolve_relative_path(&base_dir, p));

  let wasm_path = resolve_relative_path(&base_dir, &opts.wasm_path);
  let sig_opt = opts.sig_path.clone();
  let manifest_opt = opts.manifest_path.clone();
  let prov_opt = opts.provenance_path.clone();
  let tuf_ts_opt = opts.tuf_timestamp_path.clone();
  let tuf_snap_opt = opts.tuf_snapshot_path.clone();
  let tuf_tgt_opt = opts.tuf_targets_path.clone();
  let base_for_read = base_dir.clone();
  struct PreparedLayer {
    media_type: &'static str,
    digest: String,
    body: RequestBody,
    len: usize,
  }
  struct PreparedPush {
    wasm_digest: String,
    wasm_len: usize,
    layers: Vec<PreparedLayer>,
    sidecars: Vec<String>,
  }
  let PreparedPush { wasm_digest, wasm_len, layers: layer_blobs, sidecars } = crate::blocking(
    move || -> Result<PreparedPush, String> {
      let wasm_bytes = read_bounded_bytes(&wasm_path, MAX_WASM_FILE_BYTES).map_err(|e| format!("failed to read `{}`: {e}", wasm_path.display()))?;
      validate_wasm_component_header(Some(&wasm_path), &wasm_bytes).map_err(|e| e.to_string())?;
      let wasm_digest = sha256_digest(&wasm_bytes);
      let wasm_len = wasm_bytes.len();

      let sig_path = discover_optional_file(sig_opt.as_deref(), &base_for_read, &[wasm_signature_sidecar_path(&wasm_path)]);
      let manifest_path = discover_manifest_sidecar(manifest_opt.as_deref(), &base_for_read, &wasm_path);
      let prov_path = discover_optional_file(prov_opt.as_deref(), &base_for_read, &[wasm_provenance_sidecar_path(&wasm_path), cordis_integrity::sidecar_path_for(&wasm_path, "provenance.json")]);

      let mut layers = vec![PreparedLayer { media_type: OCI_WASM_LAYER_MEDIA_TYPE, digest: wasm_digest.clone(), body: RequestBody::from(wasm_bytes), len: wasm_len }];
      let mut sidecars = Vec::new();
      let mut push_sidecar = |media_type: &'static str, label: &str, bytes: Vec<u8>| {
        let len = bytes.len();
        layers.push(PreparedLayer { media_type, digest: sha256_digest(&bytes), body: RequestBody::from(bytes), len });
        sidecars.push(label.to_owned());
      };
      if let Some(p) = sig_path {
        let b = read_bounded_bytes(&p, MAX_SIGNATURE_FILE_BYTES).map_err(|e| format!("failed to read signature `{}`: {e}", p.display()))?;
        push_sidecar(OCI_SIG_LAYER_MEDIA_TYPE, "signature", b);
      }
      if let Some(p) = manifest_path {
        let manifest = load_wasm_manifest_file(&p)?;
        let b = encode_postcard(&manifest).map_err(|e| format!("failed to encode manifest `{}` as postcard: {e}", p.display()))?;
        if b.len() > MAX_MANIFEST_FILE_BYTES {
          return Err(format!("encoded manifest `{}` exceeds limit of {MAX_MANIFEST_FILE_BYTES} bytes", p.display()));
        }
        push_sidecar(OCI_MANIFEST_LAYER_MEDIA_TYPE, "manifest", b);
      }
      if let Some(p) = prov_path {
        let b = read_bounded_bytes(&p, MAX_DSSE_ENVELOPE_BYTES).map_err(|e| format!("failed to read provenance `{}`: {e}", p.display()))?;
        push_sidecar(OCI_PROVENANCE_LAYER_MEDIA_TYPE, "provenance", b);
      }
      for (explicit, media_type, label) in [
        (tuf_ts_opt.as_deref(), OCI_TUF_TIMESTAMP_LAYER_MEDIA_TYPE, "tuf-timestamp"),
        (tuf_snap_opt.as_deref(), OCI_TUF_SNAPSHOT_LAYER_MEDIA_TYPE, "tuf-snapshot"),
        (tuf_tgt_opt.as_deref(), OCI_TUF_TARGETS_LAYER_MEDIA_TYPE, "tuf-targets"),
      ] {
        if let Some(raw) = explicit {
          let p = resolve_relative_path(&base_for_read, raw);
          let b = read_bounded_bytes(&p, MAX_TUF_METADATA_BYTES).map_err(|e| format!("failed to read {label} `{}`: {e}", p.display()))?;
          push_sidecar(media_type, label, b);
        }
      }
      Ok(PreparedPush { wasm_digest, wasm_len, layers, sidecars })
    },
    |e| format!("OCI artifact read task failed: {e}"),
  )
  .await?;

  let client = OciClient::new(&reference.registry, opts.insecure_http, ca_path.as_deref(), creds, static_token)?;
  let res = async {
    let config_digest = sha256_digest(OCI_EMPTY_CONFIG_BYTES);
    let descriptors: Vec<OciDescriptor> =
      layer_blobs.iter().map(|l| OciDescriptor { media_type: l.media_type.to_owned(), digest: l.digest.clone(), size: l.len as u64, annotations: BTreeMap::new() }).collect();

    let mut uploads = Vec::with_capacity(1 + layer_blobs.len());
    uploads.push((config_digest.clone(), RequestBody::from(Bytes::from_static(OCI_EMPTY_CONFIG_BYTES)), OCI_EMPTY_CONFIG_BYTES.len()));
    for l in layer_blobs {
      uploads.push((l.digest, l.body, l.len));
    }
    let uploaded_flags = try_join_all(uploads.into_iter().map(|(digest, body, len)| {
      let client = &client;
      let repo = reference.repository.as_str();
      async move { client.upload_blob(repo, &digest, body, len).await }
    }))
    .await?;
    let layers_uploaded = uploaded_flags.into_iter().filter(|&u| u).count();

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
    let manifest_len = manifest_bytes.len();
    let local_manifest_digest = sha256_digest(&manifest_bytes);
    let server_digest = client.put_manifest(&reference.repository, reference.manifest_ref(), RequestBody::from(manifest_bytes)).await?;
    if let Some(ref sd) = server_digest
      && sd != &local_manifest_digest
    {
      return Err(format!("registry returned mismatched manifest digest `{sd}` (expected `{local_manifest_digest}`)"));
    }
    Ok(OciPushOutput { reference: opts.reference.clone(), digest: local_manifest_digest, manifest_bytes: manifest_len, wasm_digest, wasm_bytes: wasm_len, layers_uploaded, sidecars })
  }
  .await;
  client.dispose().await;
  res
}

pub async fn run_oci_pull(opts: &OciPullOptions) -> Result<OciPullOutput, String> {
  run_oci_pull_with_extra_keys(opts, &[]).await
}

pub(crate) async fn run_oci_pull_with_extra_keys(opts: &OciPullOptions, extra_trust_keys: &[cordis_integrity::MlDsa65PublicKey]) -> Result<OciPullOutput, String> {
  let reference = OciReference::parse(&opts.reference)?;
  let base_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
  let out_path = opts.out_path.as_deref().map(|p| resolve_relative_path(&base_dir, p)).unwrap_or_else(|| base_dir.join(reference.default_wasm_filename()));
  let cache_root = resolve_cache_dir(opts.cache_dir.as_deref(), &base_dir);
  let (creds, static_token) = resolve_auth(&reference.registry, opts.username.as_deref(), opts.password_stdin, opts.token_env.as_deref()).await?;
  let trust_store = build_runtime_trust_store(&opts.trust_keys, extra_trust_keys, Some(&base_dir), None)?;
  let provenance_policy =
    build_slsa_provenance_policy(opts.require_provenance, &opts.provenance_builders, &opts.provenance_build_types, opts.provenance_max_age_secs, opts.provenance_min_finished_on_unix_secs)?;
  if provenance_policy.is_some() && trust_store.is_none() {
    return Err("SLSA provenance verification requires `--trust-key` or `--trust-store`".to_owned());
  }
  if opts.require_tuf && trust_store.is_none() {
    return Err("TUF freshness verification requires `--trust-key` or `--trust-store`".to_owned());
  }
  if trust_store.is_none() && !opts.allow_unsigned_wasm {
    return Err(format!("refusing to pull unverified OCI artifact `{}` without `--trust-key` / `--trust-store` (pass `--allow-unsigned-wasm` to allow unsigned pulls in local/dev)", opts.reference));
  }
  let ca_path = opts.ca_cert.as_deref().map(|p| resolve_relative_path(&base_dir, p));
  let client = OciClient::new(&reference.registry, opts.insecure_http, ca_path.as_deref(), creds, static_token)?;

  let res = async {
    let (manifest_bytes, hdr_digest) = client.get_manifest(&reference.repository, reference.manifest_ref()).await?;
    let manifest_digest = sha256_digest(&manifest_bytes);
    if let Some(ref hd) = hdr_digest
      && hd.trim() != manifest_digest
    {
      return Err(format!("OCI manifest `Docker-Content-Digest` header mismatch: header `{hd}`, computed `{manifest_digest}`"));
    }
    if let Some(ref pinned) = reference.digest
      && pinned != &manifest_digest
    {
      return Err(format!("OCI manifest digest mismatch: expected `{pinned}`, got `{manifest_digest}`"));
    }
    let pulled: PulledOciManifest = serde_json::from_slice(&manifest_bytes).map_err(|e| format!("invalid OCI manifest JSON: {e}"))?;
    let is_index = matches!(pulled.media_type.as_deref(), Some("application/vnd.oci.image.index.v1+json" | "application/vnd.docker.distribution.manifest.list.v2+json"))
      || (pulled.manifests.is_some() && pulled.layers.is_none());
    if is_index {
      return Err(format!("OCI Image Index / manifest list is not supported for `{}` (expected single-artifact OCI image manifest)", opts.reference));
    }
    if pulled.schema_version != 2 {
      return Err(format!("unsupported OCI manifest schemaVersion {} (expected 2)", pulled.schema_version));
    }
    let _config = pulled.config.ok_or_else(|| "invalid OCI manifest JSON: missing `config` descriptor".to_owned())?;
    let layers = pulled.layers.ok_or_else(|| "invalid OCI manifest JSON: missing `layers` array".to_owned())?;

    #[derive(Clone, Copy)]
    enum LayerKind {
      Wasm,
      Sig,
      Manifest,
      Provenance,
      TufTimestamp,
      TufSnapshot,
      TufTargets,
    }
    let mut wasm_layer: Option<&OciDescriptor> = None;
    let mut sig_layer: Option<&OciDescriptor> = None;
    let mut manifest_layer: Option<&OciDescriptor> = None;
    let mut prov_layer: Option<&OciDescriptor> = None;
    let mut tuf_ts_layer: Option<&OciDescriptor> = None;
    let mut tuf_snap_layer: Option<&OciDescriptor> = None;
    let mut tuf_tgt_layer: Option<&OciDescriptor> = None;
    for layer in &layers {
      let slot = match layer.media_type.as_str() {
        OCI_WASM_LAYER_MEDIA_TYPE => Some(&mut wasm_layer),
        OCI_SIG_LAYER_MEDIA_TYPE => Some(&mut sig_layer),
        OCI_MANIFEST_LAYER_MEDIA_TYPE => Some(&mut manifest_layer),
        OCI_PROVENANCE_LAYER_MEDIA_TYPE => Some(&mut prov_layer),
        OCI_TUF_TIMESTAMP_LAYER_MEDIA_TYPE => Some(&mut tuf_ts_layer),
        OCI_TUF_SNAPSHOT_LAYER_MEDIA_TYPE => Some(&mut tuf_snap_layer),
        OCI_TUF_TARGETS_LAYER_MEDIA_TYPE => Some(&mut tuf_tgt_layer),
        _ => None,
      };
      if let Some(slot) = slot {
        if slot.is_some() {
          return Err(format!("OCI manifest `{manifest_digest}` contains duplicate `{}` layer", layer.media_type));
        }
        *slot = Some(layer);
      }
    }
    let wasm_layer = wasm_layer.ok_or_else(|| format!("OCI manifest `{manifest_digest}` contains no `{OCI_WASM_LAYER_MEDIA_TYPE}` layer"))?;
    let mut fetch_plan: Vec<(LayerKind, &str, u64, usize)> = vec![(LayerKind::Wasm, wasm_layer.digest.as_str(), wasm_layer.size, MAX_WASM_FILE_BYTES)];
    for (kind, layer, max_bytes) in [
      (LayerKind::Sig, sig_layer, MAX_SIGNATURE_FILE_BYTES),
      (LayerKind::Manifest, manifest_layer, MAX_MANIFEST_FILE_BYTES),
      (LayerKind::Provenance, prov_layer, MAX_DSSE_ENVELOPE_BYTES),
      (LayerKind::TufTimestamp, tuf_ts_layer, MAX_TUF_METADATA_BYTES),
      (LayerKind::TufSnapshot, tuf_snap_layer, MAX_TUF_METADATA_BYTES),
      (LayerKind::TufTargets, tuf_tgt_layer, MAX_TUF_METADATA_BYTES),
    ] {
      if let Some(layer) = layer {
        fetch_plan.push((kind, layer.digest.as_str(), layer.size, max_bytes));
      }
    }

    let fetched = try_join_all(fetch_plan.into_iter().map(|(kind, digest, size, max_bytes)| {
      let client = &client;
      let repo = reference.repository.as_str();
      let cache = cache_root.as_deref();
      async move { client.fetch_blob_cached(repo, digest, size, max_bytes, cache).await.map(|(b, h)| (kind, b, h)) }
    }))
    .await?;

    let mut cache_hits = 0usize;
    let mut wasm_bytes = Bytes::new();
    let mut sig_bytes: Option<Bytes> = None;
    let mut sidecar_manifest_bytes: Option<Bytes> = None;
    let mut prov_bytes: Option<Bytes> = None;
    let mut tuf_ts_bytes: Option<Bytes> = None;
    let mut tuf_snap_bytes: Option<Bytes> = None;
    let mut tuf_tgt_bytes: Option<Bytes> = None;
    for (kind, bytes, hit) in fetched {
      cache_hits += usize::from(hit);
      match kind {
        LayerKind::Wasm => wasm_bytes = bytes,
        LayerKind::Sig => sig_bytes = Some(bytes),
        LayerKind::Manifest => sidecar_manifest_bytes = Some(bytes),
        LayerKind::Provenance => prov_bytes = Some(bytes),
        LayerKind::TufTimestamp => tuf_ts_bytes = Some(bytes),
        LayerKind::TufSnapshot => tuf_snap_bytes = Some(bytes),
        LayerKind::TufTargets => tuf_tgt_bytes = Some(bytes),
      }
    }
    if let Some(ref p) = opts.tuf_timestamp_path {
      let full = resolve_relative_path(&base_dir, p);
      tuf_ts_bytes = Some(Bytes::from(read_bounded_bytes(&full, MAX_TUF_METADATA_BYTES).map_err(|e| format!("failed to read TUF timestamp `{}`: {e}", full.display()))?));
    }
    if let Some(ref p) = opts.tuf_snapshot_path {
      let full = resolve_relative_path(&base_dir, p);
      tuf_snap_bytes = Some(Bytes::from(read_bounded_bytes(&full, MAX_TUF_METADATA_BYTES).map_err(|e| format!("failed to read TUF snapshot `{}`: {e}", full.display()))?));
    }
    if let Some(ref p) = opts.tuf_targets_path {
      let full = resolve_relative_path(&base_dir, p);
      tuf_tgt_bytes = Some(Bytes::from(read_bounded_bytes(&full, MAX_TUF_METADATA_BYTES).map_err(|e| format!("failed to read TUF targets `{}`: {e}", full.display()))?));
    }
    validate_wasm_component_header(Some(&out_path), &wasm_bytes).map_err(|e| e.to_string())?;

    let (verified, tuf_verified) = if let Some(ref store) = trust_store {
      let decoded_manifest = decode_optional_sidecar(Some(&oci_manifest_sidecar_path(&out_path)), sidecar_manifest_bytes.as_deref())?.map(|(_, m)| m);
      let envelope = decode_bundle_envelope(sig_bytes.as_deref(), decoded_manifest.as_ref())
        .map_err(|e| format!("failed to decode ML-DSA-65 signature from OCI artifact: {e}"))?
        .ok_or_else(|| format!("OCI artifact `{}` is unsigned (missing ML-DSA-65 signature layer)", opts.reference))?;
      let expected_name = opts
        .plugin_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| reference.repository.rsplit('/').next().map(|leaf| leaf.strip_suffix(".wasm").unwrap_or(leaf)).filter(|s| !s.is_empty()));
      verify_wasm_bundle_envelope(store, &out_path, &wasm_bytes, &envelope, decoded_manifest.as_ref(), expected_name, ManifestCheckMode::WithFallback)
        .map_err(|e| format!("ML-DSA-65 signature verification failed for OCI artifact `{}`: {e}", opts.reference))?;
      if let Some(ref pb) = prov_bytes {
        let prov_json = std::str::from_utf8(pb).map_err(|e| format!("invalid SLSA provenance UTF-8 in OCI artifact `{}`: {e}", opts.reference))?;
        let prov_env = DsseEnvelope::from_json(prov_json).map_err(|e| format!("invalid SLSA provenance DSSE envelope in OCI artifact `{}`: {e}", opts.reference))?;
        let default_policy = SlsaProvenancePolicy::new().allow_any_builder().allow_any_build_type();
        let active_policy = provenance_policy.as_ref().unwrap_or(&default_policy);
        let subject_name = expected_name;
        verify_wasm_slsa_provenance(store, &wasm_bytes, &prov_env, subject_name, active_policy)
          .map_err(|e| format!("SLSA provenance verification failed for OCI artifact `{}`: {e}", opts.reference))?;
      } else if provenance_policy.is_some() {
        return Err(format!("OCI artifact `{}` is missing required SLSA provenance layer (`{OCI_PROVENANCE_LAYER_MEDIA_TYPE}`)", opts.reference));
      }
      let has_any_tuf = tuf_ts_bytes.is_some() || tuf_snap_bytes.is_some() || tuf_tgt_bytes.is_some();
      let tuf_ok = if opts.require_tuf || has_any_tuf {
        let (Some(ts), Some(snap), Some(tgt)) = (tuf_ts_bytes.as_deref(), tuf_snap_bytes.as_deref(), tuf_tgt_bytes.as_deref()) else {
          return Err(format!("OCI artifact `{}` is missing required TUF metadata layers (timestamp, snapshot, targets)", opts.reference));
        };
        let state_path = opts.tuf_state.as_deref().map(|p| resolve_relative_path(&base_dir, p)).or_else(|| {
          cache_root.as_deref().map(|root| {
            let repo_key = cordis_integrity::blake3_hash(format!("{}/{}", reference.registry, reference.repository).as_bytes()).to_hex();
            root.join("tuf").join(format!("{repo_key}.state.postcard"))
          })
        });
        let mut tuf_state = match state_path.as_deref() {
          Some(p) => load_tuf_state(p).map_err(|e| format!("failed to load TUF rollback state `{}`: {e}", p.display()))?,
          None => TufMetadataState::new(),
        };
        let target_path = opts.tuf_target_path.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).unwrap_or_else(|| reference.default_wasm_filename());
        let bundle = TufMetadataBundle::new(ts.to_vec(), snap.to_vec(), tgt.to_vec());
        let now = cordis_integrity::current_unix_secs("run_oci_pull").map_err(|e| e.to_string())?;
        verify_tuf_bundle_for_wasm_at(store, &mut tuf_state, &bundle, &target_path, &wasm_bytes, opts.tuf_targets_threshold.unwrap_or(1), now)
          .map_err(|e| format!("TUF freshness verification failed for OCI artifact `{}`: {e}", opts.reference))?;
        if let Some(ref p) = state_path {
          save_tuf_state_atomic(p, &tuf_state).map_err(|e| format!("failed to persist TUF rollback state `{}`: {e}", p.display()))?;
        }
        true
      } else {
        false
      };
      (true, tuf_ok)
    } else {
      (false, false)
    };

    let wasm_len = wasm_bytes.len();
    let out_for_write = out_path.clone();
    let sidecars = crate::blocking(
      move || -> Result<Vec<PathBuf>, String> {
        if let Some(parent) = non_empty_parent(&out_for_write) {
          create_dir_all_nofollow(parent, None).map_err(|e| format!("failed to create output directory `{}`: {e}", parent.display()))?;
        }
        write_file_atomic(&out_for_write, &wasm_bytes, "pulled wasm component")?;
        let mut sidecars = Vec::new();
        let sig_path = wasm_signature_sidecar_path(&out_for_write);
        if let Some(bytes) = sig_bytes {
          write_file_atomic(&sig_path, &bytes, "pulled wasm signature")?;
          sidecars.push(sig_path);
        } else {
          remove_stale_sidecar(&sig_path, "wasm signature sidecar")?;
        }
        let manifest_candidates = oci_manifest_sidecar_candidates(&out_for_write);
        if let Some(bytes) = sidecar_manifest_bytes {
          let primary = &manifest_candidates[0];
          write_file_atomic(primary, &bytes, "pulled wasm manifest")?;
          sidecars.push(primary.clone());
          for stale in &manifest_candidates[1..] {
            if stale != primary {
              remove_stale_sidecar(stale, "wasm manifest sidecar")?;
            }
          }
        } else {
          for stale in &manifest_candidates {
            remove_stale_sidecar(stale, "wasm manifest sidecar")?;
          }
        }
        let prov_path = wasm_provenance_sidecar_path(&out_for_write);
        if let Some(bytes) = prov_bytes {
          write_file_atomic(&prov_path, &bytes, "pulled wasm provenance")?;
          sidecars.push(prov_path);
        } else {
          remove_stale_sidecar(&prov_path, "wasm provenance sidecar")?;
        }
        let parent_dir = non_empty_parent(&out_for_write).unwrap_or_else(|| Path::new("."));
        for (bytes, fname, label) in
          [(tuf_ts_bytes, TUF_TIMESTAMP_FILENAME, "pulled TUF timestamp"), (tuf_snap_bytes, TUF_SNAPSHOT_FILENAME, "pulled TUF snapshot"), (tuf_tgt_bytes, TUF_TARGETS_FILENAME, "pulled TUF targets")]
        {
          let p = parent_dir.join(fname);
          if let Some(bytes) = bytes {
            write_file_atomic(&p, &bytes, label)?;
            sidecars.push(p);
          } else {
            remove_stale_sidecar(&p, label)?;
          }
        }
        Ok(sidecars)
      },
      |e| format!("OCI output write task failed: {e}"),
    )
    .await?;

    Ok(OciPullOutput {
      reference: opts.reference.clone(),
      digest: manifest_digest,
      wasm_path: out_path,
      wasm_digest: wasm_layer.digest.clone(),
      wasm_bytes: wasm_len,
      cache_hits,
      verified,
      tuf_verified,
      sidecars,
    })
  }
  .await;
  client.dispose().await;
  res
}

pub async fn run_oci_login(opts: &OciLoginOptions) -> Result<OciLoginOutput, String> {
  let server = normalize_registry_server(opts.server.as_deref())?;
  let Some((creds, static_token)) = resolve_explicit_auth(opts.username.as_deref(), opts.password_stdin, opts.token_env.as_deref())? else {
    return Err("`cordis oci login` requires credentials via `--username <user> --password-stdin` or `--token-env <var>`".to_owned());
  };
  let base_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
  let ca_path = opts.ca_cert.as_deref().map(|p| resolve_relative_path(&base_dir, p));
  let client = OciClient::new(&server, opts.insecure_http, ca_path.as_deref(), creds.clone(), static_token.clone())?;
  let verify_res = client.verify_login(&server).await;
  client.dispose().await;
  verify_res?;

  let (store_user, store_secret, out_user) = match (creds, static_token) {
    (Some(c), _) => (c.username.clone(), c.password, Some(c.username)),
    (None, Some(tok)) => (String::new(), tok, None),
    (None, None) => unreachable!(),
  };
  match store_credentials(&server, &store_user, &store_secret, None).await? {
    StoredCredentialTarget::Helper(helper) => Ok(OciLoginOutput { server, username: out_user, storage: "helper".to_owned(), helper: Some(helper), config_path: None }),
    StoredCredentialTarget::ConfigFile(path) => {
      eprintln!("warning: storing unencrypted credentials in `{}` (configure a Docker credential helper to avoid plaintext storage)", path.display());
      Ok(OciLoginOutput { server, username: out_user, storage: "config".to_owned(), helper: None, config_path: Some(path) })
    }
  }
}

pub async fn run_oci_logout(opts: &OciLogoutOptions) -> Result<OciLogoutOutput, String> {
  let server = normalize_registry_server(opts.server.as_deref())?;
  let erased = erase_credentials(&server, None).await?;
  Ok(OciLogoutOutput { server, helper: erased.helper, removed_from_config: erased.removed_from_config })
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
    OciAction::Login(o) => {
      let out = run_oci_login(o).await?;
      if o.json {
        serde_json::to_string_pretty(&out).map(CommandOutput::Payload).map_err(|e| format!("JSON encode failed: {e}"))
      } else if let Some(ref helper) = out.helper {
        Ok(CommandOutput::Status(format!("Logged in to {} (stored via credential helper `{helper}`)", out.server)))
      } else {
        let loc = out.config_path.as_deref().map_or_else(|| "Docker config".to_owned(), |p| p.display().to_string());
        Ok(CommandOutput::Status(format!("Logged in to {} (stored in `{loc}`)", out.server)))
      }
    }
    OciAction::Logout(o) => {
      let out = run_oci_logout(o).await?;
      if o.json {
        serde_json::to_string_pretty(&out).map(CommandOutput::Payload).map_err(|e| format!("JSON encode failed: {e}"))
      } else if out.helper.is_some() || out.removed_from_config {
        Ok(CommandOutput::Status(format!("Logged out of {}", out.server)))
      } else {
        Ok(CommandOutput::Status(format!("No stored credentials found for {}", out.server)))
      }
    }
  }
}
